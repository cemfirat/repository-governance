# Reusable security baseline

**Version:** 2026-12-22. Implements part of [Application Security](../../standards/application-security.md). The public reusable workflow is called from approved first-party repositories by full commit SHA. It never replaces existing product-specific CI, security review, ASVS evidence or release gates.

## Scope of this first implementation

| Profile | Scanned dependency scope |
| --- | --- |
| source | No supported/recognized dependency manifest in the tracked tree; secret detection only |
| npm | Root package.json + package-lock.json (v2/v3), including development packages |
| npm-multi | Opt-in npm v3 workspaces and independent lock roots; each lockfile is inventoried and scanned independently |
| composer | Root composer.json + composer.lock, including development packages |
| composer-npm | Both pairs |
| pnpm | Root package.json + pnpm-lock.yaml v9.0, single root importer, registry-style package identities only |
| npm-pnpm | Root package.json and both root Node lockfiles; both are scanned independently |

Outside the explicit `npm-multi` profile, common dependency manifests, missing pairs, nested workspaces, symlinks, submodules and unresolved Git LFS content fail closed for manual scope review. This is intentionally conservative, not a complete detector of all programming languages or dependencies. WordPress core/plugins, vendored libraries, GitHub Actions, CDNs, build artifacts, OS/container packages and other ecosystems need separate reviewed coverage. Source-only must not be treated as dependency security approval.

The `npm-multi` profile is the explicit exception to the single-root npm scope. It supports a restricted npm v3 lock format, root workspace members and independently locked subprojects, requires an explicit root `packageManager` version, and rejects dependency-bearing manifests without a lock or validated workspace membership. The bounded inventory supports at most 16 lock roots and 20,000 package identities per lock root. This profile currently permits no dependency-free standalone manifests. Its canonical caller pins the central workflow and trusted inventory-policy checkout to the same full commit SHA. Before import, the workflow copies only the four SHA-256-pinned policy source modules into a fresh private temporary directory; bytecode caches and other checkout files are not imported. Unsupported paths, manager settings, lock graphs and registry sources fail closed. No npm install, project script or target scanner configuration is executed; every lockfile needs its own exact scanner evidence.

Uses Trivy 0.77.0 from its [immutable official release](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0), with the Linux x64 archive SHA-256 from the release asset metadata fixed in the reusable workflow. Only GitHub-hosted Ubuntu runners; checkout pinned to reviewed commit, no persisted credentials, no inherited secrets, no project build/install scripts. Only exact tracked regular Git blobs copied into isolated scratch space; scanner configuration/ignore files from the target are not loaded, telemetry disabled, dependency identification offline; fresh advisory DB downloaded from configured default registries, timestamp required within 72 hours. Raw reports stay in ephemeral runner scratch space, never printed or uploaded. Redacted counts only. Findings require controlled private triage; an isolated local reproduction may retain a protected report. A secret detection can be a false positive; don't bypass or publish a credential, rotate confirmed exposed secrets. Any recognized secret or high/critical/unknown-severity advisory blocks the scoped check. Medium/low findings are counted and need normal risk triage. No automatic exception mechanism in this first version.

Secret scanning is current tracked snapshot, not Git history, and only recognizes supported patterns/content. The scanner can miss vulnerabilities; successful report/lockfile inventory checks and positive/negative self-tests are necessary but not a full application audit. No SAST, dynamic testing, full SBOM, deployed configuration or ASVS conformance is claimed.

## Controlled enrollment

1. Read target AGENTS, current issue, release freeze and existing CI/stack; identify all manifest pairs, independent security layers, and explicit risk profile. Do not edit excluded workstreams/forks. Read-only inventory is allowed within the authorized scope.
2. Select the reviewed merged central SHA; render a candidate caller **locally**, inspect before committing:

   ```bash
   python3 scripts/security_enrollment.py render --ref FULL_CENTRAL_SHA --profile npm-multi --trigger marker
   ```

   Use trigger push for repos where normal branch pushes intentionally run CI, marker only for repos whose existing contract uses exactly .github/branch-ci-trigger. Optional --weekly adds Monday 05:17 UTC (GitHub scheduling may be delayed/disabled); review runner budget and existing cadence first. Never choose a trigger on behalf of a repository without reading its rules.

3. Save reviewed caller at .github/workflows/security-baseline.yml on a dedicated branch and follow its actual local gate, exact-head Branch-CI, separate PR-CI and merge-tree verification. Do not add a required check before the workflow is on main and a real eligible PR run/check name is proven. Diagnose findings privately before enrollment; no dummy pass, no blanket allowlist.
4. Verify actual GitHub Actions job/check name (expected Security baseline / Scan source, **not assumed**), source app ID and successful PR evidence. Existing setup.sh supports multiple explicit --check arguments; preserve every existing check, strict merge rule, no-bypass and special-case ruleset. Only use the existing safe dry-run and explicitly authorized admin procedure. Do not force changes to custom rulesets. Verify with a negative/positive merge-blockade test when safe.
5. Inventory regularly and after version changes. Use `./scripts/setup.sh --security-audit audit --ref FULL_CENTRAL_SHA --all` (or `--repository OWNER/REPO`, repeat `--exclude OWNER/REPO` for parallel/excluded work). Output contains private repo names; keep it private. Exact canonical caller comparison detects pin/config drift, not semantic equivalence; custom versions need review. Audit is read-only. NO_CANONICAL_CALLER does not mean no security workflow. RULESET_DECLARED means a matching active strict no-bypass rule declares the expected check; it does not prove a real scan or effective blockade. Unknown/inaccessible state is not safe. Exit 2 means review needed, exit 1 API/setup failure. Inventory capped at 1000 by existing gh helper; cap is treated as incomplete.
6. Upgrade pins via reviewed per-repo changes after testing the new central release; do not track main or a movable tag. Existing repo-specific tests, release gates, independent application assessment and privacy boundaries continue.

## Evidence and maintenance

The central validation workflow calls this reusable workflow on its own source and enables synthetic self-tests: clean and ephemeral private key fixture, known-vulnerable npm and Composer development dependency lockfiles (combined), absent scanner inventory and invalid profiles. Dependency fixtures are generated only in runner scratch space; no real secret or vulnerable dependency is committed/installed. Central test success is not a fleet scan. Add supported stacks and broader scanners only after real fixture and negative gate tests; the existing issue records subsequent rollout phases.


## Embedded required-job drift audit

The standalone enrollment audit remains a separate read-only command. For repositories that deliberately embed the scanner as a prerequisite of an existing required job, use the separate read-only command:

```bash
./scripts/setup.sh --security-drift --manifest /private/path/security-drift.json
```

Record a reviewed manifest in the **private** portfolio, not in this public repository and not in a target workflow-generated artifact. Each entry binds the exact workflow Git blob (not a branch/commit SHA), active workflow ID, active merge ruleset ID, complete expected GitHub Actions check-name set, required downstream gate name, scanner profile, immutable reviewed scanner commit and scanner Git blob. The complete workflow must already have been reviewed for event coverage, fail-closed dependency and failure step, and proven real branch/PR CI. Do not generate trusted entries from unreviewed current content or automatically refresh a drifted fingerprint. The central repository alone may record its local reusable workflow with local_scanner=true. Preserve a pending independent-review flag until actual evidence exists.

Example schema (synthetic identities only; not a real baseline):

```json
{
  "schema": 1,
  "records": [
    {
      "repository": "example/project",
      "path": ".github/workflows/validate.yml",
      "blob": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "workflow_id": 123,
      "rule_id": 456,
      "checks": ["Existing required CI"],
      "gate": "Existing required CI",
      "profile": "source",
      "scanner_ref": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "scanner_blob": "cccccccccccccccccccccccccccccccccccccccc",
      "local_scanner": false,
      "review_pending": false
    }
  ]
}
```

Target commit and workflow blob identities may use either full SHA-1 (40 lowercase hexadecimal characters) or SHA-256 (64). The drift audit verifies both the identity width and Git blob hash over the actual bytes, fails closed for mixed formats, and never updates the trusted manifest automatically. Central scanner references and scanner blobs remain SHA-1 because the reviewed central repository uses that format; schema 1 and existing records are unchanged. The standalone enrollment audit also accepts full target IDs of either format. This read-only tooling compatibility does not establish hosted checkout or reusable-workflow support for a SHA-256 repository; exact target Branch/PR CI and all existing enrollment gates remain mandatory.

The audit reads only the listed repositories using authenticated gh API GET requests, pins content reads to observed main, verifies Git blob identities and scanner pin, checks active workflow state, exact required-check contexts and app 15368, strict checks, no bypass, a pull-request rule and exact main target. It rechecks main for concurrent changes. CONFIG_MATCH means recorded configuration matched, not a new scan, independent review, protection against a malicious PR changing its own workflow, full ruleset/hard-guardrail audit, live negative merge test or ASVS conformance. REVIEW_PENDING means the recorded configuration matched but review evidence is explicitly outstanding. DRIFT and UNKNOWN require investigation; no automatic fix, approval or admin write. Exit 0 only for all CONFIG_MATCH, 2 for any other result, 1 for invalid manifest. Repositories absent from the trusted manifest are not audited; continue using the portfolio inventory and standalone enrollment audit for coverage. GitHub API evidence is not an atomic snapshot of all settings.

The standalone enrollment audit similarly binds canonical caller bytes to the regular-file Git blob in the observed `main` tree and rechecks `main` after its readback; incomplete or changing evidence is `UNKNOWN`, never a clean enrollment.


## Direct GitHub Actions reference integrity

Use the read-only local inventory from a reviewed governance checkout:

```bash
./scripts/setup.sh --security-action-pins --repo /path/to/target --ref FULL_COMMIT_SHA
```

Requires Git with `rev-parse --show-object-format=storage` support and Ruby 2.7+ with its standard Psych, JSON, Open3 and OptionParser libraries; no additional package download, token, network or target build is required. The inventory accepts full SHA-1 and SHA-256 target commit IDs, validates the repository storage object format, and checks committed definition blob IDs against that format. Direct external Action references still require the existing 40-character pin syntax; a 64-character string alone is not newly accepted as an immutable Action reference. Audit an explicitly approved repository and exact commit, not a dirty worktree. It reads the committed blobs of root .github/workflows/*.yml or .yaml and tracked action.yml/action.yaml definitions anywhere in the tree. It examines actual job-level reusable workflow calls and step-level uses references (including composite actions); it does not search arbitrary shell strings. Ambiguous YAML (aliases, explicit tags, duplicate keys), malformed definitions, unsupported Git entries and incomplete parsing fail closed. No auto-rewrite or external code execution.

The report counts direct reference occurrences: SHA (40-character lowercase commit reference), DIGEST (explicit docker:// sha256 digest), LOCAL (tracked same-tree definition or local Dockerfile), MUTABLE (symbolic or short reference/image tag), UNKNOWN (unsupported reference or missing local definition). Exit 0 means no mutable/unknown references in this **direct syntactic scope**, not a full security pass; a repository with no definitions reports zero. Exit 2 requires pinning/triage; exit 1 is unavailable evidence. The report avoids emitting arbitrary uses values. Keep private repository output private.

A syntactically complete SHA/digest does not prove that the commit belongs to the intended upstream release, is uncompromised or still safe. Verify provenance and release compatibility separately before replacing symbolic refs. This does not resolve remote/transitive actions, Docker bases, action inputs installing tools, workflow permissions, injected expressions, advisory status, Git history, local Dockerfiles/JavaScript internals, or runtime/release behavior. A LOCAL result only confirms tracked target presence, not the content of a runtime checkout. Do not equate this check with full CI/CD SAST (e.g. zizmor) or ASVS. Existing central validation runs the offline fixtures and requires this direct pin check on its exact committed source. Each other repo requires separate reviewed adoption; preserve local gates, triggers and publication boundaries. No new required check or scheduled scan is created automatically.


## Restricted pnpm v9 profiles

The pnpm and npm-pnpm profiles retain the original fail-closed tracked-source policy (including rejection of symlinks, submodules and unresolved LFS pointers). pnpm uses a restricted single-document, single-root-importer v9.0 format. A bounded Ruby Psych AST parser rejects aliases, tags, duplicate/merge keys and unsupported lock/manifest shapes; no package scripts or dependencies are executed or installed. Manifest/importer direct dependency names and specifiers must agree, package and snapshot name/version inventories must agree, and the actual pnpm scanner report must include every expected name/version pair, including development packages. Multiple peer contexts may share a package name/version. Resolution integrity fields are required for the restricted registry-style scope; this does not authenticate package bytes. Other formats, workspaces, non-registry sources, explicit patches and mixed Composer/pnpm combinations require manual review, not a fallback to source. The dual npm-pnpm profile requires both lockfile results independently; it neither reconciles nor selects an authoritative package manager. npm and Composer also require every expected locked package name/version pair, including development packages and multiple versions of one npm package. Only the conventional numeric Composer v-prefix is normalized; npm versions remain exact. Invalid or missing package identities fail closed. The inventory is not proof of installation or a complete dependency graph. The real scanner self-tests cover a known-vulnerable development-only pnpm fixture, a second locked version, and separate npm and pnpm inventories and advisory evidence. A valid lockfile is not proof of installed or deployed packages. Each repository still requires scoped adoption and local/branch/PR gates; no repository is enrolled by this change.
