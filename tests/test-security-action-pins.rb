# frozen_string_literal: true
require 'tmpdir'
require 'fileutils'
require_relative '../scripts/security-action-pins'

A = SecurityActionPins
SHA = 'a' * 40
DIGEST = 'b' * 64
WF = '.github/workflows/ci.yml'

checks = 0
verify = lambda do |condition|
  raise 'Assertion failed' unless condition
  checks += 1
end
invalid = lambda do |raw|
  begin
    A.references(WF, raw)
  rescue A::EvidenceError
    checks += 1
  else
    raise 'Invalid YAML accepted'
  end
end
raw = <<~YAML
  name: CI
  on: [push, pull_request]
  jobs:
    build:
      steps:
        - uses: actions/checkout@#{SHA}
        - {uses: 'actions/setup-node@v4'}
        - run: |
            echo 'uses: ignored/repo@v1'
        - uses: ./custom
    call:
      uses: ./.github/workflows/reusable.yml
    remote:
      uses: owner/repo/.github/workflows/a.yml@#{SHA}
YAML
refs = A.references(WF, raw)
verify.call(refs.length == 5)
paths = ['custom/action.yml', '.github/workflows/reusable.yml']
verify.call(refs.map { |k, v| A.classify(k, v, paths) } == %w[SHA MUTABLE LOCAL LOCAL SHA])
verify.call(A.classify('step', "docker://ubuntu@sha256:#{DIGEST}", []) == 'DIGEST')
verify.call(A.classify('step', 'docker://ubuntu:24.04', []) == 'MUTABLE')
verify.call(A.classify('step', 'actions/checkout@abcdef', []) == 'MUTABLE')
verify.call(A.classify('step', './missing', []) == 'UNKNOWN')
verify.call(A.classify('step', './custom/../other', paths) == 'UNKNOWN')
verify.call(A.classify('job', './custom', paths) == 'UNKNOWN')
verify.call(A.classify('job', "owner/repo@#{SHA}", []) == 'UNKNOWN')
verify.call(A.classify('step', 'owner/repo@${{ inputs.ref }}', []) == 'UNKNOWN')
verify.call(A.classify('step', ['not a scalar'], []) == 'UNKNOWN')
verify.call(A.references('custom/action.yml', "runs: {using: composite, steps: [{uses: 'actions/checkout@v4'}]}") == [['step', 'actions/checkout@v4']])
verify.call(A.references('custom/action.yml', 'runs: {using: node24, main: index.js}').empty?)
invalid.call("jobs: {build: {steps: [], steps: []}}")
invalid.call("jobs: {build: &b {steps: []}, other: *b}")
invalid.call("jobs: {build: {steps: !custom []}}")
invalid.call("jobs: {build: {steps: []}}\n---\njobs: {}")
invalid.call('jobs: {build: {uses: foo, steps: []}}')
invalid.call('jobs: {build: {steps: wrong}}')
Dir.mktmpdir do |root|
  A.git(root, 'init', '-q')
  FileUtils.mkdir_p(File.join(root, '.github/workflows'))
  File.write(File.join(root, WF), "jobs: {build: {steps: [{uses: 'actions/checkout@#{SHA}'}]}}\n")
  A.git(root, 'add', '.')
  A.git(root, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'fixture')
  head = A.git(root, 'rev-parse', 'HEAD').strip
  # A dirty working copy must not change the audited commit.
  File.write(File.join(root, WF), 'jobs: {build: {steps: [{uses: actions/checkout@v4}]}}')
  result = A.audit(root, head)
  verify.call(result['definitions'] == 1 && result['counts']['SHA'] == 1 && result['counts']['MUTABLE'] == 0)
  A.git(root, 'add', '.')
  A.git(root, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'mutable fixture')
  verify.call(A.audit(root, A.git(root, 'rev-parse', 'HEAD').strip)['counts']['MUTABLE'] == 1)
end
puts "Action pin fixtures passed: #{checks} assertions"
