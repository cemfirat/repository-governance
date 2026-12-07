#!/usr/bin/env ruby
# frozen_string_literal: true

require 'json'
require 'open3'
require 'optparse'
require 'psych'

module SecurityActionPins
  class EvidenceError < StandardError; end
  SHA = /\A[0-9a-f]{40}\z/
  OBJECT_FORMATS = { 'sha1' => 40, 'sha256' => 64 }.freeze
  WORKFLOW = %r{\A\.github/workflows/[^/]+\.ya?ml\z}
  ACTION = %r{(?:\A|/)action\.ya?ml\z}
  MAX_BYTES = 1_048_576

  def self.need(condition, message)
    raise EvidenceError, message unless condition
  end

  # AST only: never instantiate YAML objects, expand aliases or accept duplicate keys.
  def self.node_value(node, depth = 0)
    need(depth <= 80 && !node.tag && !node.anchor, 'Unsupported YAML tag, anchor or depth')
    case node
    when Psych::Nodes::Scalar
      node.value
    when Psych::Nodes::Sequence
      node.children.map { |child| node_value(child, depth + 1) }
    when Psych::Nodes::Mapping
      node.children.each_slice(2).each_with_object({}) do |(key, value), result|
        need(key.is_a?(Psych::Nodes::Scalar), 'Non-scalar YAML key')
        name = node_value(key, depth + 1)
        need(!result.key?(name) && name != '<<', 'Duplicate or merge YAML key')
        result[name] = node_value(value, depth + 1)
      end
    else
      raise EvidenceError, 'Unsupported YAML node'
    end
  end

  def self.parse(raw)
    need(raw.bytesize <= MAX_BYTES && raw.valid_encoding?, 'Oversized or non-UTF-8 definition')
    stream = Psych.parse_stream(raw)
    need(stream.children.size == 1, 'Expected exactly one YAML document')
    value = node_value(stream.children.first.root)
    need(value.is_a?(Hash), 'Expected YAML mapping')
    value
  rescue Psych::Exception, NoMethodError
    raise EvidenceError, 'Invalid or unsupported YAML definition'
  end

  def self.steps_refs(steps)
    need(steps.is_a?(Array) && steps.all? { |s| s.is_a?(Hash) }, 'Invalid steps')
    steps.filter_map { |s| ['step', s['uses']] if s.key?('uses') }
  end

  def self.references(path, raw)
    value = parse(raw)
    if WORKFLOW.match?(path)
      jobs = value['jobs']
      need(jobs.is_a?(Hash) && !jobs.empty?, 'Missing jobs')
      jobs.values.flat_map do |job|
        need(job.is_a?(Hash), 'Invalid job')
        if job.key?('uses')
          need(!job.key?('steps'), 'Job mixes uses and steps')
          [['job', job['uses']]]
        else
          steps_refs(job['steps'])
        end
      end
    else
      runs = value['runs']
      need(runs.is_a?(Hash), 'Missing action runs')
      case runs['using']
      when 'composite' then steps_refs(runs['steps'])
      when /\Anode\d+\z/, 'docker' then [] # Executable action internals are outside this check.
      else raise EvidenceError, 'Unknown action runtime'
      end
    end
  end

  def self.classify(kind, reference, regular_paths)
    return 'UNKNOWN' unless reference.is_a?(String) && !reference.empty? && reference == reference.strip
    return 'UNKNOWN' if reference.match?(/[[:space:][:cntrl:]]/) || reference.include?('${{')
    if reference.start_with?('./')
      path = reference.delete_prefix('./')
      return 'UNKNOWN' if path.split('/').any? { |p| p == '..' || p == '.' || p.empty? } || path.include?('\\')
      if kind == 'job'
        return WORKFLOW.match?(path) && regular_paths.include?(path) ? 'LOCAL' : 'UNKNOWN'
      end
      prefix = path.empty? ? '' : path + '/'
      return %w[action.yml action.yaml Dockerfile].any? { |p| regular_paths.include?(prefix + p) } ? 'LOCAL' : 'UNKNOWN'
    end
    if reference.start_with?('docker://')
      return 'UNKNOWN' unless kind == 'step'
      return reference.match?(%r{\Adocker://[^@]+@sha256:[0-9a-f]{64}\z}) ? 'DIGEST' : 'MUTABLE'
    end
    match = %r{\A([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)@([^@]+)\z}.match(reference)
    return 'UNKNOWN' unless match && match[1].split('/').none? { |p| p == '.' || p == '..' }
    if kind == 'job'
      return 'UNKNOWN' unless match[1].split('/').drop(2).join('/').match?(WORKFLOW)
    end
    SHA.match?(match[2]) ? 'SHA' : 'MUTABLE'
  end

  def self.git(root, *args)
    stdout, _stderr, status = Open3.capture3('git', '-C', root, *args)
    need(status.success?, 'Git source evidence unavailable')
    stdout
  end

  def self.audit(root, ref)
    width = OBJECT_FORMATS[git(root, 'rev-parse', '--show-object-format=storage').strip]
    need(width, 'Unsupported target Git object format')
    object_id = /\A[0-9a-f]{#{width}}\z/
    need(object_id.match?(ref), 'Require a full Git commit in the target object format')
    need(git(root, 'rev-parse', '--verify', "#{ref}^{commit}").strip == ref, 'Commit identity mismatch')
    entries = git(root, 'ls-tree', '-r', '-z', '--full-tree', '-l', ref).split("\0").map do |record|
      metadata, path = record.split("\t", 2)
      mode, type, oid, size = metadata.split
      need(path && path.valid_encoding?, 'Unsupported Git path encoding')
      [path, mode, type, oid, size]
    end
    regular = entries.select { |_, mode, type, _, _| type == 'blob' && %w[100644 100755].include?(mode) }.map(&:first)
    definitions = entries.select { |path, *_| WORKFLOW.match?(path) || ACTION.match?(path) }
    rows = definitions.flat_map do |path, mode, type, oid, size|
      need(type == 'blob' && %w[100644 100755].include?(mode) && object_id.match?(oid) && size.match?(/\A\d+\z/) && size.to_i <= MAX_BYTES, 'Unsupported definition Git entry')
      raw = git(root, 'cat-file', 'blob', oid).force_encoding(Encoding::UTF_8)
      references(path, raw).map do |kind, reference|
        # Do not expose arbitrary strings, expressions or credentials in logs.
        { 'path' => path, 'kind' => kind, 'status' => classify(kind, reference, regular) }
      end
    end
    counts = %w[SHA DIGEST LOCAL MUTABLE UNKNOWN].to_h { |status| [status, rows.count { |r| r['status'] == status }] }
    { 'commit' => ref, 'definitions' => definitions.size, 'counts' => counts, 'references' => rows,
      'scope' => 'direct uses references only; syntax, not upstream provenance or transitive security' }
  end

  def self.cli(argv)
    options = { root: '.' }
    OptionParser.new do |p|
      p.on('--repo PATH') { |v| options[:root] = v }
      p.on('--ref SHA') { |v| options[:ref] = v }
    end.parse!(argv)
    need(argv.empty? && options[:ref], 'Require --ref FULL_COMMIT_SHA')
    report = audit(options[:root], options[:ref])
    puts JSON.pretty_generate(report)
    report['counts'].values_at('MUTABLE', 'UNKNOWN').sum.zero? ? 0 : 2
  rescue EvidenceError, OptionParser::ParseError, SystemCallError
    warn 'Action pin inventory unavailable: source, parser or scope evidence incomplete'
    1
  end
end

exit SecurityActionPins.cli(ARGV) if $PROGRAM_NAME == __FILE__
