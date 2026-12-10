import base64
import copy
import itertools
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from security_npm_report import LEVELS, strict_npm_report_inventory, verify_npm_report
from security_npm_resolution import strict_npm_inventory
from security_npm_scope import ScopeError


class NpmReportTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.external = {
            "package-lock.json": {("lib", "1.0.0-rc.2+root"), ("lib", "2.0.0+member"),
                                  ("shared", "3.0.0"), ("parent", "1.0.0")},
            "apps/client/package-lock.json": {("lib", "2.0.0+member"), ("shared", "3.0.0")},
            "tools/independent/package-lock.json": {("lib", "1.0.0-rc.2+other")},
        }
        self.local = {lock: {("@fixture/client", "2.0.0+workspace")} if lock == "package-lock.json"
                      else set() for lock in self.external}
        main = {"name": "fixture", "version": "1.0.0", "packageManager": "npm@10.9.2",
                "workspaces": ["apps/*"], "dependencies": {"lib": "1.0.0-rc.2+root", "parent": "1.0.0"}}
        member = {"name": "@fixture/client", "version": "2.0.0+workspace",
                  "devDependencies": {"lib": "2.0.0+member", "shared": "3.0.0"}}
        independent = {"name": "fixture-tools", "version": "1.0.0",
                       "devDependencies": {"lib": "1.0.0-rc.2+other"}}
        self.docs = {
            "package.json": main, "apps/client/package.json": member,
            "tools/independent/package.json": independent,
            "tools/empty/package.json": {"name": "empty", "version": "1.0.0"},
            "package-lock.json": self.lock(main, {
                "apps/client": member, "node_modules/@fixture/client": {"link": True, "resolved": "apps/client"},
                "node_modules/lib": self.package("lib", "1.0.0-rc.2+root"),
                "apps/client/node_modules/lib": self.package("lib", "2.0.0+member"),
                "node_modules/shared": self.package("shared", "3.0.0"),
                "node_modules/parent": self.package("parent", "1.0.0", dependencies={"shared": "3.0.0"}),
                # A second physical copy of an identical package is legitimate.
                "node_modules/parent/node_modules/shared": self.package("shared", "3.0.0"),
            }),
            "apps/client/package-lock.json": self.lock(member, {
                "node_modules/lib": self.package("lib", "2.0.0+member"),
                "node_modules/shared": self.package("shared", "3.0.0"),
            }),
            "tools/independent/package-lock.json": self.lock(independent, {
                "node_modules/lib": self.package("lib", "1.0.0-rc.2+other"),
            }),
        }
        self.kwargs = {"npm_manager": "npm@10.9.2", "standalone_manifests": ["tools/empty/package.json"]}

    @staticmethod
    def package(name, version, **fields):
        return {"version": version,
                "resolved": f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz",
                "integrity": "sha512-" + base64.b64encode(bytes(64)).decode(), **fields}

    @staticmethod
    def lock(manifest, entries):
        return {"name": manifest["name"], "version": manifest["version"], "lockfileVersion": 3,
                "packages": copy.deepcopy({"": manifest, **entries})}

    def write(self):
        for path, data in self.docs.items():
            dest = self.root / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(json.dumps(data))
        return list(self.docs)

    def inventory(self):
        return strict_npm_report_inventory(self.root, self.write(), **self.kwargs)

    @staticmethod
    def packages(pairs):
        return [{"Name": n, "Version": v} for n, v in sorted(pairs)]

    @staticmethod
    def advisory(pair, severity="HIGH"):
        return {"VulnerabilityID": "FIXTURE-001", "PkgName": pair[0], "InstalledVersion": pair[1],
                "Severity": severity}

    def report(self, include_local=True):
        return {"SchemaVersion": 2, "ArtifactType": "filesystem", "ArtifactName": str(self.root),
                "Results": [{"Target": lock, "Class": "lang-pkgs", "Type": "npm",
                             "Packages": self.packages(pairs | (self.local[lock] if include_local else set()))}
                            for lock, pairs in self.external.items()]}

    def verify(self, report):
        return verify_npm_report(report, self.root, self.external, self.local)

    def test_inventory_uses_validated_workspace_links_not_project_roots(self):
        self.assertEqual(self.inventory(), (self.external, self.local))
        self.assertEqual(self.verify(self.report()), dict.fromkeys(LEVELS, 0))
        self.assertEqual(self.verify(self.report(include_local=False)), dict.fromkeys(LEVELS, 0))
        # An independently locked member is not a local installed package of itself.
        self.assertFalse(self.local["apps/client/package-lock.json"])
        # Dependency-free standalone and project root declarations are not exceptions.
        for pair in (("empty", "1.0.0"), ("fixture", "1.0.0"), ("fixture-tools", "1.0.0")):
            report = self.report()
            report["Results"][0]["Packages"] += self.packages({pair})
            with self.subTest(pair=pair), self.assertRaisesRegex(ScopeError, "Foreign npm package"):
                self.verify(report)

    def test_inventory_rejects_local_registry_identity_collision(self):
        packages = self.docs["package-lock.json"]["packages"]
        packages["node_modules/parent"]["dependencies"]["@fixture/client"] = "2.0.0+workspace"
        path = "node_modules/parent/node_modules/@fixture/client"
        packages[path] = self.package("@fixture/client", "2.0.0+workspace")
        # The prior graph can account for both paths, but a name/version-only
        # report cannot distinguish this local link from the registry package.
        previous = strict_npm_inventory(self.root, self.write(), **self.kwargs)
        self.assertIn(("@fixture/client", "2.0.0+workspace"), previous["package-lock.json"])
        with self.assertRaisesRegex(ScopeError, "Ambiguous local and registry npm identity"):
            self.inventory()
        packages[path] = self.package("@fixture/client", "2.0.0+registry")
        external, local = self.inventory()
        self.assertIn(("@fixture/client", "2.0.0+registry"), external["package-lock.json"])
        self.assertEqual(local, self.local)

    def test_inventory_preserves_prior_scope_and_graph_rejections(self):
        original = copy.deepcopy(self.docs)
        for change in (
                lambda d: d["package-lock.json"]["packages"].pop("node_modules/@fixture/client"),
                lambda d: d["package-lock.json"]["packages"]["node_modules/@fixture/client"].update(resolved="apps/other"),
                lambda d: d["package-lock.json"]["packages"]["node_modules/parent"]["dependencies"].update(shared="4.0.0"),
                lambda d: d["tools/empty/package.json"].update(dependencies={"lib": "1.0.0"}),
                lambda d: d["package.json"].update(volta={"npm": "11.0.0"})):
            self.docs = copy.deepcopy(original)
            change(self.docs)
            with self.assertRaises(ScopeError):
                self.inventory()
        self.docs = original
        self.assertEqual(self.inventory(), (self.external, self.local))

    def test_exact_targets_schema_artifact_and_duplicate_rows(self):
        good = self.report()
        mixed = copy.deepcopy(good)
        mixed["Results"][1]["Target"] = "./apps/client/package-lock.json"
        mixed["Results"][2]["Target"] = str(self.root / "tools/independent/package-lock.json")
        mixed["Results"].reverse()
        self.assertEqual(self.verify(mixed), dict.fromkeys(LEVELS, 0))
        changes = (
            lambda r: r.update(SchemaVersion=True), lambda r: r.update(SchemaVersion=2.0),
            lambda r: r.update(SchemaVersion=3), lambda r: r.update(ArtifactType="repository"),
            lambda r: r.update(ArtifactName=""), lambda r: r.update(ArtifactName=str(self.root) + "/"),
            lambda r: r.update(ArtifactName=str(self.root / "other")), lambda r: r.update(ArtifactName="fixture"),
            lambda r: r.update(Results=None), lambda r: r["Results"].pop(),
            lambda r: r["Results"].append(copy.deepcopy(r["Results"][0])),
            lambda r: r["Results"].__setitem__(1, dict(r["Results"][0], Target="./package-lock.json")),
            lambda r: r["Results"][1].update(Target="other/package-lock.json"),
            lambda r: r["Results"][1].update(Target="apps/client/../client/package-lock.json"),
            lambda r: r["Results"][1].update(Target=str(self.root.parent / "apps/client/package-lock.json")),
            lambda r: r["Results"][1].update(Target="apps//client/package-lock.json"),
            lambda r: r["Results"][1].update(Target="apps\\client\\package-lock.json"),
            lambda r: r["Results"][1].update(Target=["apps/client/package-lock.json"]),
            lambda r: r["Results"][1].update(Class="os-pkgs"),
            lambda r: r["Results"][1].update(Type="pnpm"),
            lambda r: r["Results"].__setitem__(1, None),
        )
        for i, change in enumerate(changes):
            report = copy.deepcopy(good)
            change(report)
            with self.subTest(case=i), self.assertRaises(ScopeError):
                self.verify(report)
        with self.assertRaisesRegex(ScopeError, "Invalid npm scan root"):
            verify_npm_report(good, Path("relative"), self.external, self.local)
        with self.assertRaisesRegex(ScopeError, "Invalid npm scan root"):
            verify_npm_report(good, self.root / "missing", self.external, self.local)

    def test_exact_package_sets_exhaustive_root_contamination(self):
        universe = sorted(set().union(*self.external.values(), *self.local.values(), {("foreign", "9.0.0")}))
        # Every subset, every lock row; includes omissions, unions, swaps, wrong
        # raw builds, legitimate shared pairs, and the optional exact local pair.
        for index, (lock, expected) in enumerate(self.external.items()):
            for size in range(len(universe) + 1):
                for subset in itertools.combinations(universe, size):
                    actual = set(subset)
                    report = self.report()
                    report["Results"][index]["Packages"] = self.packages(actual)
                    with self.subTest(lock=lock, subset=subset):
                        if expected <= actual <= expected | self.local[lock]:
                            self.assertEqual(self.verify(report), dict.fromkeys(LEVELS, 0))
                        else:
                            with self.assertRaises(ScopeError):
                                self.verify(report)

    def test_raw_identity_malformed_and_duplicate_packages_rejected(self):
        for change in (
                lambda row: row.update(Packages=None), lambda row: row.update(Packages={}),
                lambda row: row.update(Packages=[]), lambda row: row["Packages"].append(None),
                lambda row: row["Packages"].append(copy.deepcopy(row["Packages"][0])),
                lambda row: row["Packages"][0].update(Name="lib "),
                lambda row: row["Packages"][0].update(Name=[]),
                lambda row: row["Packages"][0].update(Version="1.0.0-rc.02+other"),
                lambda row: row["Packages"][0].update(Version="1.0.0-rc.2"),
                lambda row: row["Packages"][0].update(Version="1.0.0-rc.2+root"),
                lambda row: row["Packages"][0].update(Version=None)):
            report = self.report()
            change(report["Results"][2])
            with self.assertRaises(ScopeError):
                self.verify(report)

    def test_all_advisories_count_including_local_and_unknown(self):
        report = self.report()
        root, member, independent = report["Results"]
        root["Vulnerabilities"] = [self.advisory(("lib", "1.0.0-rc.2+root"), "CRITICAL"),
                                   self.advisory(("lib", "2.0.0+member"), "MEDIUM"),
                                   self.advisory(("@fixture/client", "2.0.0+workspace"), "HIGH")]
        member["Vulnerabilities"] = [self.advisory(("shared", "3.0.0"), "LOW"),
                                     self.advisory(("lib", "2.0.0+member"), "HIGH")]
        independent["Vulnerabilities"] = [self.advisory(("lib", "1.0.0-rc.2+other"), value)
                                          for value in ("UNKNOWN", "high", None, [], {}, "NEW")]
        independent["Vulnerabilities"].append({k: v for k, v in independent["Vulnerabilities"][0].items()
                                               if k != "Severity"})
        self.assertEqual(self.verify(report), {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 1, "LOW": 1, "UNKNOWN": 7})
        # Identical ID in separate locks must not deduplicate away a finding.
        self.assertEqual(self.verify(self.report()), dict.fromkeys(LEVELS, 0))

    def test_advisory_identity_must_match_same_actual_row(self):
        for item in (self.advisory(("lib", "1.0.0-rc.2+root")),
                     self.advisory(("lib", "1.0.0-rc.2")), self.advisory(("shared", "3.0.0")),
                     self.advisory(("@fixture/client", "2.0.0+workspace")),
                     dict(self.advisory(("lib", "1.0.0-rc.2+other")), VulnerabilityID=""),
                     dict(self.advisory(("lib", "1.0.0-rc.2+other")), VulnerabilityID="BAD\nID"),
                     dict(self.advisory(("lib", "1.0.0-rc.2+other")), VulnerabilityID=[]),
                     {"PkgName": "lib", "InstalledVersion": "1.0.0-rc.2+other"},
                     {"VulnerabilityID": "FIXTURE-001", "PkgName": "lib"}, None):
            report = self.report()
            report["Results"][2]["Vulnerabilities"] = [item]
            with self.subTest(item=item), self.assertRaises(ScopeError):
                self.verify(report)
        for malformed in (None, {}, "none", False):
            report = self.report()
            report["Results"][2]["Vulnerabilities"] = malformed
            with self.assertRaises(ScopeError):
                self.verify(report)
        report = self.report(include_local=False)
        report["Results"][0]["Vulnerabilities"] = [self.advisory(("@fixture/client", "2.0.0+workspace"))]
        with self.assertRaisesRegex(ScopeError, "lacks matching lock package evidence"):
            self.verify(report)

    def test_untrusted_or_ambiguous_inventory_inputs_rejected(self):
        good = self.report()
        cases = (
            ({}, {}), (self.external, {}),
            (dict(self.external, **{"../package-lock.json": {("lib", "1.0.0")}}),
             dict(self.local, **{"../package-lock.json": set()})),
            (dict(self.external, **{"other.json": {("lib", "1.0.0")}}), dict(self.local, **{"other.json": set()})),
            (dict(self.external, **{"package-lock.json": set()}), self.local),
            (dict(self.external, **{"package-lock.json": {("lib",)}}), self.local),
            (dict(self.external, **{"package-lock.json": {("lib", "1.0.0-01")}}), self.local),
            (self.external, dict(self.local, **{"package-lock.json": self.external["package-lock.json"]})),
            (self.external, dict(self.local, **{"apps/client/package-lock.json": {("@fixture/client", "2.0.0+workspace")}})),
        )
        for i, (external, local) in enumerate(cases):
            with self.subTest(case=i), self.assertRaises(ScopeError):
                verify_npm_report(good, self.root, external, local)


if __name__ == "__main__":
    unittest.main()
