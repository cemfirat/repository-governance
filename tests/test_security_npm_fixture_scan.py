import contextlib
import copy
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_npm_fixture_scan as scan
import security_npm_registry_fixture as registry
from security_npm_report_json import MAX_BYTES


# Fixed trusted fake executable exercises real launch, rlimits and raw reader,
# without pretending to provide actual Trivy or registry evidence.
PRELUDE = '''import datetime, json, os, resource, sys
from pathlib import Path
work = Path.cwd()
output = work / "vuln-report.json"
cache = work / "cache"
target = work.parent / "fixture"
assert sys.argv[1:] == ["fs", "--config=", "--ignorefile=", "--secret-config", str(work / "secret-config.yaml"),
                "--cache-dir", str(cache), "--disable-telemetry", "--skip-version-check",
                "--offline-scan", "--scanners", "vuln", "--format", "json", "--list-all-pkgs",
                "--include-dev-deps", "--no-progress", "--exit-code", "0",
                "--timeout", "8m", "--output", str(output), str(target)]
assert set(os.environ) == {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL"}
assert not output.exists() and not cache.exists()
assert (work / "secret-config.yaml").read_text() == "skip-patterns: []\\ndisable-allow-rules:\\n  - markdown\\n"
for kind, cap in ((resource.RLIMIT_CPU, 480), (resource.RLIMIT_AS, 12*1024**3), (resource.RLIMIT_FSIZE, 4*1024**3)):
    soft, hard = resource.getrlimit(kind)
    assert 0 < soft == hard <= cap
assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
meta = cache / "db" / "metadata.json"
meta.parent.mkdir(parents=True)
meta.write_text(json.dumps({"UpdatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat()}))
print("PRIVATE_TEST_VALUE")
print("PRIVATE_TEST_VALUE", file=sys.stderr)
'''


@unittest.skipUnless(sys.platform == "linux", "Linux bounded scanner fixture")
class FixtureScanTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.binary = self.base / "trusted-scanner"
        self.log = io.StringIO()
        capture = contextlib.redirect_stdout(self.log)
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)

    def scenario(self, code):
        parent = Path(tempfile.mkdtemp(dir=self.base))
        work = parent / "scanner"
        target = parent / "fixture"
        work.mkdir(mode=0o700)
        target.mkdir(mode=0o700)
        self.binary.write_text("#!" + str(Path(sys.executable).resolve()) + "\n" + PRELUDE + code + "\n")
        self.binary.chmod(0o700)
        return work, target

    def scan(self, work, target):
        return scan.run_fixture_scanner(self.binary, work, target, "vuln")

    def test_real_bounded_launch_and_strict_reader_success(self):
        work, target = self.scenario('output.write_text(json.dumps({"Results": [], "fixture": "PRIVATE_TEST_VALUE"}))')
        with patch.dict(os.environ, {"PRIVATE_TEST_VALUE": "secret"}):
            report = self.scan(work, target)
        self.assertEqual(report, {"Results": [], "fixture": "PRIVATE_TEST_VALUE"})
        self.assertFalse((work / "vuln-report.json").exists())
        log = self.log.getvalue()
        self.assertIn("Advisory database updated:", log)
        self.assertIn("Bounded fixture scan samples: report_bytes=", log)
        self.assertIn("Bounded fixture scanner and strict raw JSON reader completed", log)
        self.assertNotIn("PRIVATE_TEST_VALUE", log)
        self.assertNotIn(str(work), log)

    def test_process_failure_never_reads_output(self):
        work, target = self.scenario('output.write_text("{}"); sys.exit(7)')
        with patch.object(scan, "read_report", side_effect=AssertionError("must not read")) as reader:
            with self.assertRaisesRegex(scan.FixtureScanError, "^Bounded fixture scanner execution failed$"):
                self.scan(work, target)
        reader.assert_not_called()
        self.assertEqual(self.log.getvalue(), "")

    def test_missing_malformed_duplicate_and_oversized_reports_rejected(self):
        for code in ("pass", 'output.write_text("{PRIVATE_TEST_VALUE")',
                     'output.write_text(\'{"x":1,"x":2}\')', 'output.write_bytes(b"\\xff")',
                     f'with output.open("wb") as handle: handle.truncate({MAX_BYTES + 1})'):
            with self.subTest(code=code):
                work, target = self.scenario(code)
                with self.assertRaisesRegex(scan.FixtureScanError, "^Bounded fixture scanner report rejected$"):
                    self.scan(work, target)
        self.assertEqual(self.log.getvalue(), "")

    def test_report_symlink_and_hardlink_rejected(self):
        for code in ('other = work / "other"; other.write_text("{}"); output.symlink_to(other)',
                     'other = work / "other"; other.write_text("{}"); os.link(other, output)'):
            with self.subTest(code=code):
                work, target = self.scenario(code)
                with self.assertRaisesRegex(scan.FixtureScanError, "^Bounded fixture scanner report rejected$"):
                    self.scan(work, target)
        self.assertEqual(self.log.getvalue(), "")

    def test_missing_bad_stale_future_or_naive_database_rejected(self):
        for code in ('meta.unlink()', 'meta.write_text("{}")',
                     'meta.write_text(json.dumps({"UpdatedAt": "2000-01-01T00:00:00Z"}))',
                     'meta.write_text(json.dumps({"UpdatedAt": "2999-01-01T00:00:00Z"}))',
                     'meta.write_text(json.dumps({"UpdatedAt": "2026-01-01T00:00:00"}))',
                     'meta.write_text(\'{"UpdatedAt":"a","UpdatedAt":"b"}\')',
                     'other = work / "other"; meta.rename(other); meta.symlink_to(other)'):
            with self.subTest(code=code):
                work, target = self.scenario('output.write_text("{}")\n' + code)
                with self.assertRaisesRegex(scan.FixtureScanError, "^Bounded fixture advisory database evidence rejected$"):
                    self.scan(work, target)
                self.assertFalse((work / "vuln-report.json").exists())
        self.assertEqual(self.log.getvalue(), "")

    def test_nonprivate_nonfresh_or_wrong_scope_rejected_before_launch(self):
        with patch.object(scan, "run_bounded", side_effect=AssertionError("must not launch")) as launch:
            for mode in ("public", "stale", "kind", "target", "binary"):
                with self.subTest(mode=mode):
                    work, target = self.scenario("pass")
                    binary = self.binary
                    kind = "vuln"
                    if mode == "public":
                        work.chmod(0o755)
                    elif mode == "stale":
                        (work / "vuln-report.json").write_text("{}")
                    elif mode == "kind":
                        kind = "secret"
                    elif mode == "target":
                        target = work.parent
                    else:
                        binary = target / "scanner"
                    with self.assertRaisesRegex(scan.FixtureScanError, "^Bounded fixture scanner scope unavailable$"):
                        scan.run_fixture_scanner(binary, work, target, kind)
            launch.assert_not_called()
        self.assertEqual(self.log.getvalue(), "")


    def generated_tree(self, target):
        # Orchestration-only fixture: the real graph and public-registry
        # evidence are exercised separately, not simulated by these tests.
        target.rmdir()
        registry.write_manifests(target, registry.MANIFESTS)
        target.chmod(0o700)
        for lock in registry.EXPECTED:
            (target / lock).write_text("{}")
        return target, registry.check_tree(target, registry.MANIFESTS, registry.EXPECTED)

    def test_real_bounded_child_then_unchanged_fixture_then_both_verifiers(self):
        for mode, change in (("good", ""),
                             ("lock", '(target / "package-lock.json").write_text("{ }")'),
                             ("extra", '(target / "unexpected").write_text("{}")'),
                             ("mode", '(target / "package-lock.json").chmod(0o400)')):
            with self.subTest(mode=mode):
                work, target = self.scenario('output.write_text(\'{"Results":[]}\')\n' + change)
                work.rmdir()
                generated = self.generated_tree(target)
                calls = []

                def inventory(*args, **kwargs):
                    return copy.deepcopy(registry.EXPECTED), copy.deepcopy(registry.EXPECTED_LOCAL)

                def strict(report, root, external, local):
                    self.assertEqual(report, {"Results": []})
                    self.assertEqual(root, target)
                    self.assertEqual(external, registry.EXPECTED)
                    self.assertEqual(local, registry.EXPECTED_LOCAL)
                    calls.append("strict")
                    return {"CRITICAL": 0, "HIGH": 3, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}

                def reference(report, root, expected):
                    self.assertEqual(report, {"Results": []})
                    self.assertEqual(root, target)
                    self.assertEqual(expected, registry.EXPECTED)
                    calls.append("reference")
                    return {lock: [(("lodash", version), "HIGH")] for lock, version in registry.ADVISORIES.items()}

                policy = {"scanner": scan.run_fixture_scanner, "verify_multi_root_fixture": reference}
                with patch.object(registry, "generate_fixture", return_value=generated), \
                        patch.object(registry, "verify_generated_metadata"):
                    if mode == "good":
                        registry.run_fixture(work.parent, None, None, self.binary, inventory, strict, policy)
                    else:
                        with self.assertRaisesRegex(registry.FixtureError, "scanner or per-lock report evidence failed"):
                            registry.run_fixture(work.parent, None, None, self.binary, inventory, strict, policy)
                self.assertEqual(calls, ["strict", "reference"] if mode == "good" else [])

    def test_snapshot_rejects_hardlink_and_changed_bytes_before_scan(self):
        work, target = self.scenario("pass")
        work.rmdir()
        generated = self.generated_tree(target)
        lock = target / "package-lock.json"
        outside = work.parent / "outside"
        os.link(lock, outside)
        with self.assertRaisesRegex(registry.FixtureError, "Invalid registry fixture snapshot entry"):
            registry.fixture_snapshot(target)
        outside.unlink()

        def inventory(*args, **kwargs):
            lock.write_text("{ }")
            return copy.deepcopy(registry.EXPECTED), copy.deepcopy(registry.EXPECTED_LOCAL)

        with patch.object(registry, "generate_fixture", return_value=generated), \
                patch.object(registry, "verify_generated_metadata"), \
                patch.object(scan, "run_fixture_scanner", side_effect=AssertionError("must not scan")) as scanner:
            with self.assertRaisesRegex(registry.FixtureError, "changed before scanning"):
                registry.run_fixture(work.parent, None, None, self.binary, inventory, None,
                                     {"scanner": scanner})
            scanner.assert_not_called()
        self.assertFalse(work.exists())


if __name__ == "__main__":
    unittest.main()
