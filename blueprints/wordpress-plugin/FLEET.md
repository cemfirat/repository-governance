# WordPress Plugin Fleet

The fleet layer tracks which WordPress plugin repositories should follow which blueprint profile. It is intentionally separate from the per-plugin blueprint manifest.

## Inventory

Read the target blueprint version (`target_blueprint_version`) and each repository's `default_branch`, `desired_profile` and `rollout` from [`inventory.json`](inventory.json) at the revision under review. Count only entries marked `enrolled` when reporting enrollment. This records intent, not proof of the actual manifest, installation or release. Do not store credentials or release secrets in the inventory.

## Read-only planner

Start with one authorized repository. Replace `OWNER/REPO` with its exact inventory name:

```bash
python3 scripts/wordpress-plugin-fleet.py --repository OWNER/REPO
```

Add `--format json` for JSON output. Omit `--repository` only for an authorized inventory-wide read.

The planner reads `.ccf-wordpress-plugin.json` from each repository's configured default branch and classifies it as:

- `current`
- `unenrolled`
- `version-drift`
- `profile-drift`
- `invalid-manifest`
- `fetch-error`

Planning never changes another repository.

## Authentication

Public repositories need no token. For authorized private reads, set an explicit cross-repository **read-only** token in:

```text
CCF_FLEET_GITHUB_TOKEN
```

The planner deliberately does not use GitHub Actions' repository-scoped `GITHUB_TOKEN` by default. A token must be supplied consciously when cross-repository private access is actually needed.

## Read-only upgrade proposals

After the fleet planner has identified version drift, use the upgrade proposal planner:

```bash
python3 scripts/wordpress-plugin-upgrade-plan.py --repository OWNER/REPO
```

The same `--format json` and repository selection options apply.

The proposal planner is deliberately conservative:

- it never writes another repository;
- it only marks migrations as `safe-upgrade` when that exact blueprint-version migration is encoded and tested;
- unknown migrations become `manual-review`;
- repositories without a manifest become `manual-enrollment`;
- repositories marked `paused` in the fleet inventory are not fetched or changed;
- license modes are never guessed when existing metadata is ambiguous.

The guarded write-capable orchestrator consumes only explicitly safe proposals. It stages one repository at a time and separates branch creation from PR creation so branch CI can be verified first.

## Propagation model

The write-capable orchestrator preserves these boundaries:

1. calculate drift first;
2. show the exact proposed changes;
3. `--apply` creates a short-lived branch and updates only allow-listed governance files;
4. run that plugin's own branch CI;
5. `--open-pr` verifies the branch HEAD has CI/status signals and refuses while checks are pending or non-green;
6. open one focused PR only after green branch CI;
7. never merge automatically and never write directly to protected `main`.

## Rollout model

Blueprint contract changes must never be consumed silently. Enrolled repositories may temporarily appear as `version-drift` until each receives its own focused, tested upgrade.

Repositories marked `paused` stay outside automated writes. Nested-package and nonstandard-license repositories must use explicit metadata rather than being coerced into the root-level GPL baseline.
