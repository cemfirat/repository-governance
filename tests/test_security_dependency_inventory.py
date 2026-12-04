import ast
import json
from pathlib import Path
import tempfile
import textwrap
import unittest

# Execute the actual inline evidence policy, never the scanner or main entrypoint.
workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/security-baseline.yml").read_text()
source = textwrap.dedent(workflow.split("          python3 -I - <<'PY'\n", 1)[1].split("\n          PY", 1)[0])
module = ast.parse(source)
assert isinstance(module.body[-1], ast.Try)
policy = {}
exec(compile(ast.Module(body=module.body[:-1], type_ignores=[]), "<baseline-policy>", "exec"), policy)
GateError = policy["GateError"]
expected_dependencies = policy["expected_dependencies"]
evaluate_dependencies = policy["evaluate_dependencies"]


class DependencyInventoryTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.write("package-lock.json", {"lockfileVersion": 3, "packages": {
            "": {}, "node_modules/fixture-lib": {"version": "1.0.0"},
            "node_modules/parent/node_modules/fixture-lib": {"version": "2.0.0"},
        }})
        self.write("composer.lock", {"packages": [{"name": "fixture/lib", "version": "v1.0.0"}],
                                      "packages-dev": [{"name": "fixture/dev", "version": "2.0.0"}]})

    def write(self, name, value):
        (self.root / name).write_text(json.dumps(value))

    def row(self, target, *pairs):
        return {"Target": target, "Packages": [{"Name": n, "Version": v} for n, v in pairs]}

    def evaluate(self, families, *rows):
        return evaluate_dependencies({"SchemaVersion": 2, "ArtifactName": "synthetic", "Results": list(rows)},
                                     self.root, set(families))

    def test_npm_requires_all_locked_versions(self):
        self.assertEqual(expected_dependencies(self.root, "npm"),
                         {("fixture-lib", "1.0.0"), ("fixture-lib", "2.0.0")})
        self.evaluate(["npm"], self.row("package-lock.json", ("fixture-lib", "1.0.0"), ("fixture-lib", "2.0.0")))
        for version in ("1.0.0", "2.0.0", "9.0.0"):
            with self.subTest(version=version), self.assertRaises(GateError):
                self.evaluate(["npm"], self.row("package-lock.json", ("fixture-lib", version)))

    def test_npm_alias_uses_locked_package_name(self):
        self.write("package-lock.json", {"lockfileVersion": 3, "packages": {
            "": {}, "node_modules/alias": {"name": "@fixture/lib", "version": "1.0.0"},
        }})
        self.assertEqual(expected_dependencies(self.root, "npm"), {("@fixture/lib", "1.0.0")})

    def test_composer_version_and_dev_coverage(self):
        for version in ("v1.0.0", "1.0.0", "V1.0.0"):
            self.evaluate(["composer"], self.row("composer.lock", ("fixture/lib", version), ("fixture/dev", "2.0.0")))
        with self.assertRaises(GateError):
            self.evaluate(["composer"], self.row("composer.lock", ("fixture/lib", "9.0.0"), ("fixture/dev", "2.0.0")))
        with self.assertRaises(GateError):
            self.evaluate(["composer"], self.row("composer.lock", ("fixture/lib", "1.0.0")))

    def test_combined_requires_each_lockfile_inventory(self):
        npm = self.row("package-lock.json", ("fixture-lib", "1.0.0"), ("fixture-lib", "2.0.0"))
        composer = self.row("composer.lock", ("fixture/lib", "1.0.0"), ("fixture/dev", "2.0.0"))
        self.evaluate(["npm", "composer"], npm, composer)
        with self.assertRaises(GateError):
            self.evaluate(["npm", "composer"], npm, self.row("composer.lock", ("fixture/lib", "9.0.0"), ("fixture/dev", "2.0.0")))
        with self.assertRaises(GateError):
            self.evaluate(["npm", "composer"], npm)

    def test_missing_or_invalid_version_fails_closed(self):
        for version in (None, "", 1, " 1.0.0"):
            with self.subTest(version=version), self.assertRaises(GateError):
                self.evaluate(["npm"], self.row("package-lock.json", ("fixture-lib", version)))
        self.write("package-lock.json", {"lockfileVersion": 3, "packages": {"node_modules/fixture-lib": {}}})
        with self.assertRaises(GateError):
            expected_dependencies(self.root, "npm")
        self.write("composer.lock", {"packages": [{"name": "fixture/lib"}], "packages-dev": []})
        with self.assertRaises(GateError):
            expected_dependencies(self.root, "composer")


if __name__ == "__main__":
    unittest.main()
