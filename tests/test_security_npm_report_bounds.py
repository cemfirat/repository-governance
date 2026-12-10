"""Exercise the full configured semantic report caps, without npm or Trivy.

These are parsed-report tests, independent of the raw JSON budgets. Some
objects accepted here may exceed the separate raw decoder's resource limits.
"""

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from security_npm_report import (LEVELS, MAX_ADVISORIES, MAX_PACKAGES, ROOT_LOCK,
                                 check_inventories, verify_npm_report)
from security_npm_scope import ScopeError


class NpmReportBoundsTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def report(self, external, local):
        return {
            "SchemaVersion": 2, "ArtifactType": "filesystem", "ArtifactName": str(self.root),
            "Results": [
                {"Target": lock, "Class": "lang-pkgs", "Type": "npm",
                 "Packages": [{"Name": name, "Version": version}
                              for name, version in sorted(pairs | local[lock])]}
                for lock, pairs in external.items()
            ],
        }

    def verify(self, report, external, local):
        return verify_npm_report(report, self.root, external, local)

    @staticmethod
    def advisory(identifier="A", severity="HIGH"):
        return {"VulnerabilityID": identifier, "PkgName": "fixture", "InstalledVersion": "1.0.0",
                "Severity": severity}

    def test_exact_lock_root_count(self):
        external = {ROOT_LOCK: {("fixture", "1.0.0")}}
        for i in range(15):
            external[f"root-{i}/{ROOT_LOCK}"] = {("fixture", "1.0.0")}
        local = {lock: set() for lock in external}
        self.assertEqual(len(external), 16)
        self.assertEqual(self.verify(self.report(external, local), external, local), dict.fromkeys(LEVELS, 0))
        extra = f"root-extra/{ROOT_LOCK}"
        external[extra] = {("fixture", "1.0.0")}
        local[extra] = set()
        with self.assertRaisesRegex(ScopeError, "Invalid npm report inventories"):
            self.verify(self.report(external, local), external, local)
        del external[extra], local[extra]
        del external[ROOT_LOCK], local[ROOT_LOCK]
        with self.assertRaisesRegex(ScopeError, "Invalid npm report inventories"):
            self.verify(self.report(external, local), external, local)

    def test_combined_external_and_local_inventory_package_cap(self):
        # Literal policy expectations catch accidental changes to the constants.
        self.assertEqual(MAX_PACKAGES, 20_000)
        pairs = {(f"fixture-{i}", "1.0.0") for i in range(19_999)}
        external = {ROOT_LOCK: pairs}
        local = {ROOT_LOCK: {("@fixture/member", "1.0.0")}}
        report = self.report(external, local)
        self.assertEqual(len(report["Results"][0]["Packages"]), 20_000)
        self.assertEqual(self.verify(report, external, local), dict.fromkeys(LEVELS, 0))
        local[ROOT_LOCK].add(("@fixture/another", "1.0.0"))
        with self.assertRaisesRegex(ScopeError, "Invalid npm report lock inventory"):
            check_inventories(external, local)
        local[ROOT_LOCK].clear()
        pairs.add(("fixture-extra", "1.0.0"))
        self.assertEqual(len(pairs), 20_000)
        self.assertEqual(self.verify(self.report(external, local), external, local), dict.fromkeys(LEVELS, 0))
        pairs.add(("fixture-overflow", "1.0.0"))
        with self.assertRaisesRegex(ScopeError, "Invalid npm report lock inventory"):
            check_inventories(external, local)

    def test_actual_package_list_cap_and_independent_lock_counts(self):
        pairs = {(f"fixture-{i}", "1.0.0") for i in range(20_000)}
        external = {ROOT_LOCK: pairs, f"nested/{ROOT_LOCK}": pairs.copy()}
        local = {lock: set() for lock in external}
        report = self.report(external, local)
        self.assertEqual(sum(len(row["Packages"]) for row in report["Results"]), 40_000)
        self.assertEqual(self.verify(report, external, local), dict.fromkeys(LEVELS, 0))
        # A foreign row beyond the cap must fail on size, not merely identity.
        row = report["Results"][1]
        row["Packages"].append({"Name": "fixture-overflow", "Version": "1.0.0"})
        with self.assertRaisesRegex(ScopeError, "Missing or oversized npm package inventory"):
            self.verify(report, external, local)
        row["Packages"] = []
        with self.assertRaisesRegex(ScopeError, "Missing or oversized npm package inventory"):
            self.verify(report, external, local)

    def test_exact_advisory_count_and_no_cross_lock_deduplication(self):
        self.assertEqual(MAX_ADVISORIES, 200_000)
        external = {lock: {("fixture", "1.0.0")} for lock in (ROOT_LOCK, f"nested/{ROOT_LOCK}")}
        local = {lock: set() for lock in external}
        report = self.report(external, local)
        first, second = report["Results"]
        # Shared immutable-by-convention test entries keep fixture allocations
        # small; the actual verifier still visits every advisory occurrence.
        first["Vulnerabilities"] = [self.advisory()] * 200_000
        second["Vulnerabilities"] = [self.advisory(severity="UNKNOWN")]
        expected = dict.fromkeys(LEVELS, 0)
        expected.update(HIGH=200_000, UNKNOWN=1)
        self.assertEqual(self.verify(report, external, local), expected)
        first["Vulnerabilities"].append(self.advisory())
        with self.assertRaisesRegex(ScopeError, "Invalid or oversized npm advisory inventory"):
            self.verify(report, external, local)
        first["Vulnerabilities"] = []
        expected["HIGH"] = 0
        self.assertEqual(self.verify(report, external, local), expected)

    def test_exact_advisory_identity_length_and_visible_ascii(self):
        external = {ROOT_LOCK: {("fixture", "1.0.0")}}
        local = {ROOT_LOCK: set()}
        report = self.report(external, local)
        row = report["Results"][0]
        visible_ascii = "".join(chr(i) for i in range(33, 127))
        valid = (visible_ascii * 3)[:256]
        row["Vulnerabilities"] = [self.advisory("!"), self.advisory(valid)]
        expected = dict.fromkeys(LEVELS, 0)
        expected["HIGH"] = 2
        self.assertEqual(self.verify(report, external, local), expected)
        for bad in ("", valid + "A", " " + valid[1:], "A\x7f", "A\n", "\u00e4"):
            row["Vulnerabilities"] = [self.advisory(bad)]
            with self.subTest(length=len(bad)), self.assertRaisesRegex(ScopeError, "Invalid npm advisory identity"):
                self.verify(report, external, local)


if __name__ == "__main__":
    unittest.main()
