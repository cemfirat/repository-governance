# Reusable security baseline — initial rollout

**Version:** 2026-12-03. Implements part of [Application Security](../../standards/application-security.md). The public reusable workflow is called from approved first-party repositories by full commit SHA. It never replaces existing product-specific CI, security review, ASVS evidence or release gates.

## Scope of this first implementation

| Profile | Scanned dependency scope |
| --- | --- |
| source | No supported/recognized dependency manifest in the tracked tree; secret detection only |
| npm | Root package.json + package-lock.json (v2/v3), including development packages |
| composer | Root composer.json + composer.lock, including development packages |
| composer-npm | Both pairs |

Other common dependency manifests, missing pairs, nested workspaces, symlinks, submodules and unresolved Git LFS content fail closed for manual scope review. This is intentionally conservative, not a complete detector of all programming languages or dependencies. WordPress core/plugins, vendored libraries, GitHub Actions, CDNs, build artifacts, OS/container packages and other ecosystems need separate reviewed coverage. Source-only must not be treated as dependency security approval.

Uses Trivy 0.77.0 from its [immutable official release](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0), with the Linux x64 archive SHA-256 from the release asset metadata fixed in the reusable workflow. Only GitHub-hosted Ubuntu runners; checkout pinned to reviewed commit, no persisted credentials, no inherited secrets, no project build/install scripts. Only exact tracked regular Git blobs copied into isolated scratch space; scanner configuration/ignore files from the target are not loaded, telemetry disabled, dependency identification offline; fresh advisory DB downloaded from configured default registries, timestamp required within 72 hours. Raw reports stay in ephemeral runner scratch space, never printed or uploaded. Redacted counts only. Findings require controlled private triage; an isolated local reproduction may retain a protected report. A secret detection can be a false positive; don't bypass or publish a credential, rotate confirmed exposed secrets. Any recognized secret or high/critical/unknown-severity advisory blocks the scoped check. Medium/low findings are counted and need normal risk triage. No automatic exception mechanism in this first version.

Secret scanning is current tracked snapshot, not Git history, and only recognizes supported patterns/content. The scanner can miss vulnerabilities; successful report/lockfile inventory checks and positive/negative self-tests are necessary but not a full application audit. No SAST, dynamic testing, full SBOM, deployed configuration or ASVS conformance is claimed.

## Controlled enrollment

1. Read target AGENTS, current issue, release freeze and existing CI/stack; identify all manifest pairs, independent security layers, and explicit risk profile. Do not edit excluded workstreams/forks. Read-only inventory is allowed within the authorized scope.
2. Select the reviewed merged central SHA; render a candidate caller **locally**, inspect before committing:

   ```bash
   python3 scripts/security_enrollment.py render --ref FULL_CENTRAL_SHA --profile composer-npm --trigger marker
   ```

   Use trigger push for repos where normal branch pushes intentionally run CI, marker only for repos whose existing contract uses exactly .github/branch-ci-trigger. Optional --weekly adds Monday 05:17 UTC (GitHub scheduling may be delayed/disabled); review runner budget and existing cadence first. Never choose a trigger on behalf of a repository without reading its rules.

3. Save reviewed caller at .github/workflows/security-baseline.yml on a dedicated branch and follow its actual local gate, exact-head Branch-CI, separate PR-CI and merge-tree verification. Do not add a required check before the workflow is on main and a real eligible PR run/check name is proven. Diagnose findings privately before enrollment; no dummy pass, no blanket allowlist.
4. Verify actual GitHub Actions job/check name (expected Security baseline / Scan source, **not assumed**), source app ID and successful PR evidence. Existing setup.sh supports multiple explicit --check arguments; preserve every existing check, strict merge rule, no-bypass and special-case ruleset. Only use the existing safe dry-run and explicitly authorized admin procedure. Do not force changes to custom rulesets. Verify with a negative/positive merge-blockade test when safe.
5. Inventory regularly and after version changes. Use `./scripts/setup.sh --security-audit audit --ref FULL_CENTRAL_SHA --all` (or `--repository OWNER/REPO`, repeat `--exclude OWNER/REPO` for parallel/excluded work). Output contains private repo names; keep it private. Exact canonical caller comparison detects pin/config drift, not semantic equivalence; custom versions need review. Audit is read-only. NO_CANONICAL_CALLER does not mean no security workflow. RULESET_DECLARED means a matching active strict no-bypass rule declares the expected check; it does not prove a real scan or effective blockade. Unknown/inaccessible state is not safe. Exit 2 means review needed, exit 1 API/setup failure. Inventory capped at 1000 by existing gh helper; cap is treated as incomplete.
6. Upgrade pins via reviewed per-repo changes after testing the new central release; do not track main or a movable tag. Existing repo-specific tests, release gates, independent application assessment and privacy boundaries continue.

## Evidence and maintenance

The central validation workflow calls this reusable workflow on its own source and enables synthetic self-tests: clean and ephemeral private key fixture, known-vulnerable npm and Composer development dependency lockfiles (combined), absent scanner inventory and invalid profiles. Dependency fixtures are generated only in runner scratch space; no real secret or vulnerable dependency is committed/installed. Central test success is not a fleet scan. Add supported stacks and broader scanners only after real fixture and negative gate tests; the existing issue records subsequent rollout phases.
