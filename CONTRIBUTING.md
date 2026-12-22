# Contributing

Thanks for considering an improvement to this repository.

## Scope

Good contributions are small and focused, for example:

- correcting a GitHub ruleset field
- improving safety checks in the helper script
- improving documentation
- adding validation that catches a real configuration mistake

Please avoid adding organization-specific secrets, internal repository names, credentials, customer data, or private operational details.

## Pull requests

1. Read the [dated governance status](README.md#projektstand), [project steering standard](standards/project-steering.md) and current issue. Start from the latest `main`.
2. Keep the change focused.
3. Run relevant offline checks before pushing, for example:

   ```bash
   jq empty rulesets/*.json
   bash -n scripts/apply-rulesets.sh
   bash scripts/apply-rulesets.sh example/repository --profile private --dry-run >/dev/null
   bash scripts/create-protected-repository.sh example/new --profile public --template example/starter --dry-run >/dev/null
   python3 -m unittest discover -s tests -p 'test_ruleset_profiles.py' -v
   python3 scripts/validate-project-status.py templates/PROJECT-STATUS.md
   python3 scripts/validate-project-status.py README.md
   python3 -m unittest discover -s tests -p 'test_project_status.py' -v
   python3 scripts/validate-wiki-handbook.py
   ```

4. Have the complete diff reviewed independently. Push the branch and wait for **green branch CI on the exact final commit** before opening a pull request. A new commit needs its own evidence.
5. Explain the change in the PR. Require a separate green PR run for that head, resolve discussions and keep the branch up to date. Branch CI is not a substitute for PR CI.
6. After a normal merge, read back the merge commit on `main` and compare its Git tree with the reviewed head's tree. Record the commits, runs and result; investigate any mismatch before claiming integration.

Changes to bypass behavior, deletion protection, force-push protection, required approvals, or required status checks should be called out explicitly in the pull request description.
