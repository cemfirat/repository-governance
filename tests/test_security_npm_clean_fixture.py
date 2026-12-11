import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_npm_clean_fixture as clean
from security_npm_registry_fixture import fixture_snapshot


class CleanFixtureTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        self.log = io.StringIO()
        output = contextlib.redirect_stdout(self.log)
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def test_exact_generated_shape_and_metadata(self):
        root = self.work / "fixture"
        documents, expected, local = clean.generate_clean_fixture(root)
        self.assertEqual(root.stat().st_mode & 0o777, 0o700)
        self.assertEqual(len(documents), 17)
        self.assertEqual(len(expected), 16)
        self.assertEqual(len(expected["package-lock.json"]), 64)
        self.assertEqual(sum(map(len, expected.values())), 544)
        self.assertTrue(all(len(pairs) == 32 for lock, pairs in expected.items() if lock != "package-lock.json"))
        self.assertEqual(local["package-lock.json"], {("@fixture/client", "1.0.0")})
        self.assertTrue(all(not pairs for lock, pairs in local.items() if lock != "package-lock.json"))
        self.assertEqual(documents["package.json"]["packageManager"], "npm@10.9.2")
        self.assertEqual(documents["package.json"]["workspaces"], ["apps/*"])
        self.assertEqual(documents[clean.STANDALONE], {"name": "fixture-empty", "version": "1.0.0", "private": True})
        self.assertEqual(set(fixture_snapshot(root, documents, expected)), set(documents) | set(expected))
        for lock, pairs in expected.items():
            entries = json.loads((root / lock).read_text())["packages"]
            actual = set()
            for path, entry in entries.items():
                if "node_modules/" not in path or entry.get("link") is True:
                    continue
                name = path.rsplit("node_modules/", 1)[1]
                self.assertEqual(entry, clean.package_entry(name, entry["version"]))
                actual.add((name, entry["version"]))
            self.assertEqual(actual, pairs)
        self.assertFalse(any(path.is_dir() for path in root.rglob("node_modules")))

    def test_actual_graph_and_strict_report_evidence(self):
        # Full central CI runs this against the real, unchanged graph and report modules.
        from security_npm_report import strict_npm_report_inventory, verify_npm_report
        root = self.work / "fixture"
        documents, expected, local = clean.generate_clean_fixture(root)
        paths = sorted(set(documents) | set(expected))
        actual, members = strict_npm_report_inventory(root, paths, npm_manager=clean.MANAGER,
                                                      standalone_manifests=[clean.STANDALONE])
        self.assertEqual((actual, members), (expected, local))
        rows = [{"Target": lock, "Type": "npm", "Class": "lang-pkgs",
                 "Packages": [{"Name": name, "Version": version} for name, version in sorted(pairs | local[lock])]}
                for lock, pairs in expected.items()]
        report = {"SchemaVersion": 2, "ArtifactType": "filesystem", "ArtifactName": str(root), "Results": rows}
        self.assertEqual(verify_npm_report(report, root, actual, members), dict.fromkeys(clean.LEVELS, 0))
        for mutation in ("missing", "wrong-version", "foreign-lock"):
            changed = copy.deepcopy(report)
            if mutation == "missing":
                changed["Results"].pop()
            elif mutation == "wrong-version":
                changed["Results"][1]["Packages"][0]["Version"] = "999.0.0"
            else:
                changed["Results"][1]["Target"] = "foreign/package-lock.json"
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                verify_npm_report(changed, root, actual, members)

    def test_orchestration_and_fail_closed_order(self):
        for mode in ("good", "inventory-extra", "local-extra", "inventory-error", "before-change",
                     "scanner-error", "after-change", "high", "unknown", "low", "reference-advisory",
                     "reference-missing", "strict-error", "reference-error"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(dir=self.work) as tmp:
                work = Path(tmp).resolve()
                events = []
                state = {}
                original = clean.generate_clean_fixture

                def generate(root):
                    documents, expected, local = original(root)
                    state.update(expected=expected, local=local)
                    return documents, expected, local

                def inventory(root, paths, **kwargs):
                    events.append("inventory")
                    self.assertEqual(len(paths), 33)
                    self.assertEqual(kwargs, {"npm_manager": clean.MANAGER, "standalone_manifests": [clean.STANDALONE]})
                    expected, local = copy.deepcopy(state["expected"]), copy.deepcopy(state["local"])
                    if mode == "inventory-error":
                        raise ValueError("PRIVATE_TEST_VALUE")
                    if mode == "inventory-extra":
                        expected["package-lock.json"].add(("foreign", "1.0.0"))
                    if mode == "local-extra":
                        local["package-lock.json"].add(("foreign", "1.0.0"))
                    if mode == "before-change":
                        (root / "package-lock.json").write_text("{}")
                    return expected, local

                report = object()

                def scanner(binary, scanwork, target, kind):
                    events.append("scanner")
                    self.assertEqual((binary, scanwork, target, kind), (Path("/trusted/trivy"), work / "scanner", work / "fixture", "vuln"))
                    self.assertEqual(scanwork.stat().st_mode & 0o777, 0o700)
                    if mode == "scanner-error":
                        raise RuntimeError("PRIVATE_TEST_VALUE")
                    if mode == "after-change":
                        (target / "package-lock.json").chmod(0o400)
                    return report

                def strict(value, root, external, members):
                    events.append("strict")
                    self.assertIs(value, report)
                    self.assertEqual((external, members), (state["expected"], state["local"]))
                    if mode == "strict-error":
                        raise ValueError("PRIVATE_TEST_VALUE")
                    counts = dict.fromkeys(clean.LEVELS, 0)
                    if mode in ("high", "unknown", "low"):
                        counts[mode.upper()] = 1
                    return counts

                def reference(value, root, expected):
                    events.append("reference")
                    self.assertIs(value, report)
                    self.assertEqual(expected, state["expected"])
                    if mode == "reference-error":
                        raise ValueError("PRIVATE_TEST_VALUE")
                    evidence = {lock: [] for lock in expected}
                    if mode == "reference-missing":
                        evidence.pop("package-lock.json")
                    if mode == "reference-advisory":
                        evidence["package-lock.json"].append(((clean.NAMES[0], "1.0.0"), "HIGH"))
                    return evidence

                self.log.seek(0)
                self.log.truncate()
                policy = {"scanner": scanner, "verify_multi_root_fixture": reference}
                with patch.object(clean, "generate_clean_fixture", side_effect=generate):
                    if mode == "good":
                        clean.run_clean_fixture(work, Path("/trusted/trivy"), inventory, strict, policy, fixture_snapshot)
                    else:
                        with self.assertRaises(clean.CleanFixtureError) as error:
                            clean.run_clean_fixture(work, Path("/trusted/trivy"), inventory, strict, policy, fixture_snapshot)
                        self.assertNotIn("PRIVATE_TEST_VALUE", str(error.exception))
                if mode in ("inventory-extra", "local-extra", "inventory-error", "before-change"):
                    self.assertEqual(events, ["inventory"])
                elif mode in ("scanner-error", "after-change"):
                    self.assertEqual(events, ["inventory", "scanner"])
                elif mode == "strict-error":
                    self.assertEqual(events, ["inventory", "scanner", "strict"])
                else:
                    self.assertEqual(events, ["inventory", "scanner", "strict", "reference"])
                self.assertEqual("Bounded clean fixture strict and independent zero-advisory evidence verified" in self.log.getvalue(), mode == "good")


if __name__ == "__main__":
    unittest.main()
