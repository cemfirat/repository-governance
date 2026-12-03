import ast
import json
from pathlib import Path
import tempfile
import textwrap
import unittest

# Test the actual trusted inline policy, not a second implementation.
workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/security-baseline.yml").read_text()
source = textwrap.dedent(workflow.split("          python3 -I - <<'PY'\n", 1)[1].split("\n          PY", 1)[0])
module = ast.parse(source)
assert isinstance(module.body[-1], ast.Try)
policy = {}
exec(compile(ast.Module(body=module.body[:-1], type_ignores=[]), "<baseline-policy>", "exec"), policy)
GateError = policy["GateError"]
select_profile = policy["select_profile"]
pnpm_expected = policy["pnpm_expected"]
verify_pnpm_report = policy["verify_pnpm_report"]

LOCK = """lockfileVersion: '9.0'
settings:
  autoInstallPeers: true
importers:
  .:
    devDependencies:
      lodash:
        specifier: 4.17.20
        version: 4.17.20
packages:
  lodash@4.17.20:
    resolution: {integrity: sha512-test}
  lodash@4.17.21:
    resolution: {integrity: sha512-test}
snapshots:
  lodash@4.17.20: {}
  lodash@4.17.21: {}
"""


class PnpmPolicyTest(unittest.TestCase):
    def test_profiles(self):
        for paths, profile in [
            (["README.md"], "source"),
            (["package.json", "package-lock.json"], "npm"),
            (["package.json", "pnpm-lock.yaml"], "pnpm"),
            (["package.json", "package-lock.json", "pnpm-lock.yaml"], "npm-pnpm"),
            (["composer.json", "composer.lock", "package.json", "package-lock.json"], "composer-npm"),
        ]:
            select_profile(paths, profile)
        for paths, profile in [
            (["package.json"], "npm"),
            (["package.json", "pnpm-lock.yaml"], "source"),
            (["package.json", "package-lock.json", "pnpm-lock.yaml"], "pnpm"),
            (["package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"], "pnpm"),
            (["package.json", "nested/pnpm-lock.yaml"], "pnpm"),
            (["package.json", "pnpm-lock.yaml", "nested/package.json"], "pnpm"),
        ]:
            with self.assertRaises(GateError):
                select_profile(paths, profile)

    def test_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "package.json").write_text(json.dumps({"devDependencies": {"lodash": "4.17.20"}}))
            (p / "pnpm-lock.yaml").write_text(LOCK)
            self.assertEqual(pnpm_expected(p), {("lodash", "4.17.20"), ("lodash", "4.17.21")})
            verify_pnpm_report([{"Packages": [{"Name": "lodash", "Version": "4.17.20"},
                                             {"Name": "lodash", "Version": "4.17.21"}]}], p)
            with self.assertRaises(GateError):
                verify_pnpm_report([{"Packages": [{"Name": "lodash", "Version": "4.17.21"}]}], p)
            for broken in [
                LOCK.replace("'9.0'", "'6.0'"),
                LOCK.replace("  .:", "  nested:"),
                LOCK.replace("  lodash@4.17.21: {}", ""),
                LOCK.replace("specifier: 4.17.20", "specifier: 4.17.21"),
                LOCK.replace("sha512-test", "https://example.invalid"),
                LOCK.replace("settings:", "settings: &a"),
                LOCK + "\nlockfileVersion: 9.0\n",
                LOCK + "\n---\n{}\n",
            ]:
                (p / "pnpm-lock.yaml").write_text(broken)
                with self.assertRaises(GateError):
                    pnpm_expected(p)


if __name__ == "__main__":
    unittest.main()
