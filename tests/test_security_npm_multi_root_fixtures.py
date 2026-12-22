import ast
import copy
import datetime
import importlib.util
import json
import marshal
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import textwrap
import unittest
from types import SimpleNamespace
from unittest.mock import patch

# Execute the actual trusted inline fixture policy, never the main entrypoint.
workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/security-baseline.yml").read_text()
source = textwrap.dedent(workflow.split("          python3 -I - <<'PY'\n", 1)[1].split("\n          PY", 1)[0])
module = ast.parse(source)
assert isinstance(module.body[-1], ast.Try)
policy = {}
exec(compile(ast.Module(body=module.body[:-1], type_ignores=[]), "<baseline-policy>", "exec"), policy)
GateError = policy["GateError"]
make_fixture = policy["make_multi_root_fixture"]
verify = policy["verify_multi_root_fixture"]
evaluate_npm_multi = policy["evaluate_npm_multi"]
select_profile = policy["select_profile"]
POLICY_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


class MultiRootFixtureTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.target = self.root / "target"
        self.expected = make_fixture(self.target, "lodash", ("4.17.20", "4.17.19", "4.17.18"))

    def report(self, target, expected, vulnerable=False):
        rows = []
        for lock, pairs in expected.items():
            row = {"Target": lock, "Class": "lang-pkgs", "Type": "npm",
                   "Packages": [{"Name": n, "Version": v} for n, v in sorted(pairs)]}
            if vulnerable:
                row["Vulnerabilities"] = [{"VulnerabilityID": "FIXTURE-001", "PkgName": n,
                                           "InstalledVersion": v, "Severity": "HIGH"}
                                          for n, v in sorted(pairs)]
            rows.append(row)
        return {"SchemaVersion": 2, "ArtifactType": "filesystem", "ArtifactName": str(target), "Results": rows}

    def test_synthetic_fixture_exact_paths_and_versions(self):
        self.assertEqual(self.expected, {"package-lock.json": {("lodash", "4.17.20"), ("lodash", "4.17.19")},
                                        "apps/client/package-lock.json": {("lodash", "4.17.19")},
                                        "tools/independent/package-lock.json": {("lodash", "4.17.18")}})
        self.assertEqual({p.relative_to(self.target).as_posix() for p in self.target.rglob("*") if p.is_file()},
                         {p for lock in self.expected for p in (lock, lock.replace("package-lock.json", "package.json"))})
        self.assertFalse(any(p.name == "node_modules" for p in self.target.rglob("*")))
        lock = json.loads((self.target / "package-lock.json").read_text())
        self.assertEqual(lock["packages"]["node_modules/@fixture/client"],
                         {"resolved": "apps/client", "link": True})
        self.assertTrue(lock["packages"]["apps/client/node_modules/lodash"]["dev"])
        for relative in self.expected:
            manifest = json.loads((self.target / relative.replace("package-lock.json", "package.json")).read_text())
            snapshot = json.loads((self.target / relative).read_text())["packages"][""]
            self.assertEqual(manifest, snapshot)

    def test_relative_absolute_and_dot_targets(self):
        report = self.report(self.target, self.expected, vulnerable=True)
        report["Results"][1]["Target"] = str(self.target / report["Results"][1]["Target"])
        report["Results"][2]["Target"] = "./" + report["Results"][2]["Target"]
        self.assertEqual({lock: {pair for pair, _ in entries} for lock, entries in
                          verify(report, self.target, self.expected).items()}, self.expected)

    def test_production_profile_binds_each_workspace_and_lock_root(self):
        paths = sorted(path.relative_to(self.target).as_posix()
                       for path in self.target.rglob("*") if path.is_file())
        self.assertEqual(select_profile(paths, "npm-multi"), {"npm-multi"})
        with self.assertRaises(GateError):
            select_profile(["README.md"], "npm-multi")
        with self.assertRaises(GateError):
            evaluate_npm_multi(self.report(self.target, {"package-lock.json": {("lodash", "1.0.0")}}),
                               self.target, ["package.json", "package-lock.json"], POLICY_SCRIPTS)

        report = self.report(self.target, self.expected, vulnerable=True)
        self.assertEqual(evaluate_npm_multi(report, self.target, paths, POLICY_SCRIPTS),
                         {"CRITICAL": 0, "HIGH": 4, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0})

        mutations = (
            lambda value: value["Results"].pop(),
            lambda value: value["Results"][1].update(Target="tools/independent/package-lock.json"),
            lambda value: value["Results"][1]["Packages"].append(
                {"Name": "lodash", "Version": "4.17.20"}),
            lambda value: value["Results"][1]["Packages"].pop(),
        )
        for mutate in mutations:
            bad = copy.deepcopy(report)
            mutate(bad)
            with self.subTest(mutate=mutate), self.assertRaises(GateError):
                evaluate_npm_multi(bad, self.target, paths, POLICY_SCRIPTS)

        with tempfile.TemporaryDirectory(dir=self.root) as temporary:
            untrusted_policy = Path(temporary) / "scripts"
            shutil.copytree(POLICY_SCRIPTS, untrusted_policy,
                            ignore=shutil.ignore_patterns("__pycache__"))
            module = untrusted_policy / "security_npm_report.py"
            module.write_bytes(module.read_bytes() + b"\n")
            with self.assertRaisesRegex(GateError, "does not match workflow pin"):
                evaluate_npm_multi(report, self.target, paths, untrusted_policy)

    def test_untrusted_policy_bytecode_is_not_imported(self):
        report = self.report(self.target, self.expected)
        paths = sorted(path.relative_to(self.target).as_posix()
                       for path in self.target.rglob("*") if path.is_file())
        with tempfile.TemporaryDirectory(dir=self.root) as temporary:
            untrusted_policy = Path(temporary) / "scripts"
            shutil.copytree(POLICY_SCRIPTS, untrusted_policy,
                            ignore=shutil.ignore_patterns("__pycache__"))
            source = untrusted_policy / "security_npm_report.py"
            cache = Path(importlib.util.cache_from_source(str(source)))
            cache.parent.mkdir()
            code = compile("raise RuntimeError('untrusted policy bytecode executed')",
                           str(source), "exec")
            cache.write_bytes(importlib.util.MAGIC_NUMBER
                              + struct.pack("<III", 0, int(source.stat().st_mtime), source.stat().st_size)
                              + marshal.dumps(code))

            names = ("security_npm_scope", "security_npm_resolution",
                     "security_npm_semver", "security_npm_report")
            previous_modules = {name: sys.modules.pop(name) for name in names if name in sys.modules}
            try:
                counts = evaluate_npm_multi(report, self.target, paths, untrusted_policy)
                self.assertEqual(counts, {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0})
            finally:
                for name in names:
                    sys.modules.pop(name, None)
                sys.modules.update(previous_modules)

    def test_invalid_report_and_unaccounted_evidence(self):
        good = self.report(self.target, self.expected, vulnerable=True)
        changes = (
            lambda r: r.update(SchemaVersion=True),
            lambda r: r.update(SchemaVersion=3),
            lambda r: r.update(ArtifactType="container_image"),
            lambda r: r.update(ArtifactName=""),
            lambda r: r.update(Results=None),
            lambda r: r["Results"].pop(),
            lambda r: r["Results"].append(copy.deepcopy(r["Results"][0])),
            lambda r: r["Results"][1].update(Target="other/package-lock.json"),
            lambda r: r["Results"][1].update(Target="apps/client/../client/package-lock.json"),
            lambda r: r["Results"][1].update(Target=str(self.root / "apps/client/package-lock.json")),
            lambda r: r["Results"][1].update(Class="os-pkgs", Type="debian"),
            lambda r: r["Results"][1].update(Type="pnpm"),
            lambda r: r["Results"][1].update(Packages=None),
            lambda r: r["Results"][1].update(Packages=[]),
            lambda r: r["Results"][1].update(Packages=r["Results"][2]["Packages"]),
            lambda r: r["Results"][0].update(Packages=r["Results"][1]["Packages"]),
            lambda r: r["Results"][0]["Packages"][0].update(Version=None),
            lambda r: r["Results"][1].update(Vulnerabilities={}),
            lambda r: r["Results"][1]["Vulnerabilities"][0].update(InstalledVersion="9.0.0"),
            lambda r: r["Results"].append(dict(r["Results"][0], Target="./package-lock.json")),
        )
        for i, change in enumerate(changes):
            report = copy.deepcopy(good)
            change(report)
            with self.subTest(case=i), self.assertRaises(GateError):
                verify(report, self.target, self.expected)
        with self.assertRaises(GateError):
            verify(good, Path("relative"), self.expected)
        with self.assertRaises(GateError):
            verify(good, self.target, {"../package-lock.json": {("lodash", "4.17.20")}, **self.expected})

    def contaminate(self, report, expected, mode, row_index=1):
        union = set().union(*expected.values())
        if mode == "union":
            for row in report["Results"]:
                row["Packages"] = [{"Name": n, "Version": v} for n, v in sorted(union)]
                if "Vulnerabilities" in row:
                    row["Vulnerabilities"] = [{"PkgName": n, "InstalledVersion": v, "Severity": "HIGH"}
                                              for n, v in sorted(union)]
            return
        row = report["Results"][row_index]
        name, version = sorted(union - expected[row["Target"]])[0]
        row["Packages"].append({"Name": name, "Version": version})
        if mode == "foreign-advisory":
            row.setdefault("Vulnerabilities", []).append({"PkgName": name, "InstalledVersion": version,
                                                          "Severity": "HIGH"})

    def test_complete_but_contaminated_inventories_rejected(self):
        for vulnerable in (False, True):
            name = "lodash" if vulnerable else "governance-fixture-no-registry-20261209"
            versions = ("4.17.20", "4.17.19", "4.17.18") if vulnerable else ("1.0.0", "2.0.0", "3.0.0")
            target = self.root / str(vulnerable)
            expected = make_fixture(target, name, versions)
            good = self.report(target, expected, vulnerable=vulnerable)
            verify(good, target, expected)
            for mode in ("foreign", "foreign-advisory", "union"):
                for index in (range(3) if mode != "union" else (0,)):
                    report = copy.deepcopy(good)
                    self.contaminate(report, expected, mode, index)
                    with self.subTest(vulnerable=vulnerable, mode=mode, index=index), self.assertRaisesRegex(
                            GateError, "Unexpected fixture lock package/version evidence"):
                        verify(report, target, expected)

    def test_only_exact_root_workspace_identity_may_be_extra(self):
        for vulnerable in (False, True):
            report = self.report(self.target, self.expected, vulnerable=vulnerable)
            workspace = {"Name": "@fixture/client", "Version": "1.0.0"}
            report["Results"][0]["Packages"].append(workspace)
            evidence = verify(report, self.target, self.expected)
            self.assertEqual(evidence, verify(self.report(self.target, self.expected, vulnerable=vulnerable),
                                              self.target, self.expected))
            for index, package in ((0, {"Name": "@fixture/client", "Version": "9.0.0"}),
                                   (1, workspace), (2, workspace),
                                   (0, {"Name": "unrelated", "Version": "1.0.0"})):
                bad = copy.deepcopy(report)
                bad["Results"][index]["Packages"].append(package)
                with self.subTest(vulnerable=vulnerable, index=index, package=package), self.assertRaisesRegex(
                        GateError, "Unexpected fixture lock package/version evidence"):
                    verify(bad, self.target, self.expected)
            advisory = {"PkgName": "@fixture/client", "InstalledVersion": "1.0.0", "Severity": "UNKNOWN"}
            report["Results"][0].setdefault("Vulnerabilities", []).append(advisory)
            self.assertIn((("@fixture/client", "1.0.0"), "UNKNOWN"),
                          verify(report, self.target, self.expected)["package-lock.json"])
            report["Results"][1].setdefault("Vulnerabilities", []).append(advisory)
            with self.assertRaisesRegex(GateError, "Fixture advisory does not match package inventory"):
                verify(report, self.target, self.expected)

    def test_unknown_advisory_severity_is_not_clean(self):
        report = self.report(self.target, self.expected, vulnerable=True)
        report["Results"][1]["Vulnerabilities"][0]["Severity"] = None
        self.assertEqual(verify(report, self.target, self.expected)["apps/client/package-lock.json"],
                         [(("lodash", "4.17.19"), "UNKNOWN")])

    def fake_scanner(self, fault=None):
        # Simulated reports test orchestration only. Actual scanner/DB evidence
        # is required from the existing central workflow self-test on GitHub.
        def scan(binary, work, target, kind):
            if kind == "governance-invalid-scanner":
                if fault == "scanner-succeeds":
                    return {}
                if fault == "wrong-error":
                    raise GateError("different failure")
                raise GateError("Scanner failed or report missing; inspect locally with controlled access")
            vulnerable = target.name == "npm-multi-vulnerable"
            expected = (self.expected if vulnerable else {
                "package-lock.json": {("governance-fixture-no-registry-20261209", "1.0.0"),
                                      ("governance-fixture-no-registry-20261209", "2.0.0")},
                "apps/client/package-lock.json": {("governance-fixture-no-registry-20261209", "2.0.0")},
                "tools/independent/package-lock.json": {("governance-fixture-no-registry-20261209", "3.0.0")},
            })
            report = self.report(target, expected, vulnerable or fault == "clean-advisory")
            if vulnerable and fault == "missing-nested-advisory":
                report["Results"][2].pop("Vulnerabilities")
            if vulnerable and fault == "missing-root-direct-advisory":
                report["Results"][0]["Vulnerabilities"] = [{"PkgName": "lodash", "InstalledVersion": "4.17.19", "Severity": "HIGH"}]
            if vulnerable and fault == "missing-nested-result":
                report["Results"].pop()
            phase = "vulnerable" if vulnerable else "clean"
            for mode in ("foreign", "foreign-advisory", "union"):
                if fault == phase + "-" + mode:
                    self.contaminate(report, expected, mode)
            return report
        return scan

    def test_self_test_requires_all_positive_and_negative_evidence(self):
        for fault in (None, "scanner-succeeds", "wrong-error", "clean-advisory",
                      "missing-nested-advisory", "missing-root-direct-advisory", "missing-nested-result"):
            with tempfile.TemporaryDirectory() as work, self.subTest(fault=fault):
                with patch.dict(policy, {"scanner": self.fake_scanner(fault)}):
                    if fault is None:
                        policy["self_test_multi_root"](Path("/unused"), Path(work).resolve(), POLICY_SCRIPTS)
                    else:
                        with self.assertRaises(GateError):
                            policy["self_test_multi_root"](Path("/unused"), Path(work).resolve(), POLICY_SCRIPTS)


    def test_self_test_rejects_contaminated_clean_and_vulnerable_reports(self):
        for phase in ("clean", "vulnerable"):
            for mode in ("foreign", "foreign-advisory", "union"):
                fault = phase + "-" + mode
                with tempfile.TemporaryDirectory() as work, self.subTest(fault=fault):
                    with patch.dict(policy, {"scanner": self.fake_scanner(fault)}):
                        with self.assertRaisesRegex(GateError, "Unexpected fixture lock package/version evidence"):
                            policy["self_test_multi_root"](Path("/unused"), Path(work).resolve(), POLICY_SCRIPTS)

    def test_scanner_rejects_missing_failed_and_stale_evidence(self):
        # Exercise the unchanged scanner wrapper with simulated process/DB
        # outcomes. No scanner executable or registry dependency is installed.
        for fault in (None, "exit", "missing", "stale", "future"):
            with tempfile.TemporaryDirectory() as tmp, self.subTest(fault=fault):
                work = Path(tmp).resolve()
                output = work / "vuln-report.json"
                output.write_text("stale prior report")
                metadata = work / "cache" / "db" / "metadata.json"
                metadata.parent.mkdir(parents=True)

                def run(args, **kwargs):
                    self.assertFalse(output.exists())
                    self.assertEqual(set(kwargs["env"]), {"PATH", "HOME", "LANG"})
                    self.assertEqual(kwargs["cwd"], work)
                    for flag in ("--config=", "--ignorefile=", "--offline-scan",
                                 "--include-dev-deps", "--list-all-pkgs"):
                        self.assertIn(flag, args)
                    if fault != "missing":
                        output.write_text(json.dumps(self.report(self.target, self.expected)))
                    age = {"stale": 73, "future": -2}.get(fault, 1)
                    timestamp = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=age)
                    metadata.write_text(json.dumps({"UpdatedAt": timestamp.isoformat()}))
                    return SimpleNamespace(returncode=1 if fault == "exit" else 0)

                fake = SimpleNamespace(run=run, DEVNULL=-3)
                with patch.dict(policy, {"subprocess": fake}):
                    if fault is None:
                        report = policy["scanner"](Path("/unused"), work, self.target, "vuln")
                        self.assertEqual(verify(report, self.target, self.expected),
                                         {lock: [] for lock in self.expected})
                        self.assertFalse(output.exists())
                    else:
                        with self.assertRaisesRegex(GateError, "Scanner failed or report missing" if fault in
                                                    ("exit", "missing") else "timestamp outside accepted window"):
                            policy["scanner"](Path("/unused"), work, self.target, "vuln")


if __name__ == "__main__":
    unittest.main()
