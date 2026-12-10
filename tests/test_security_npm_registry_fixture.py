import copy
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_npm_registry_fixture as fixture
from security_npm_report import verify_npm_report


class RegistryFixtureTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        self.node = Path("/trusted/bin/node")
        self.cli = Path("/trusted/lib/node_modules/npm/bin/npm-cli.js")
        self.binary = Path("/trusted/trivy")
        self.calls = []
        # Mocked unit tests must not emit the real CI success marker.
        output = contextlib.redirect_stdout(io.StringIO())
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def fake_run(self, args, **kwargs):
        self.calls.append((args, kwargs))
        if args[-1] == "--version":
            return subprocess.CompletedProcess(args, 0, stdout=("v" + fixture.NODE if len(args) == 2 else fixture.NPM) + "\n")
        cwd = kwargs["cwd"]
        lock = "package-lock.json"
        if cwd.name == "generation-0":
            lock = "apps/client/package-lock.json"
        elif cwd.name == "generation-1":
            lock = "tools/independent/package-lock.json"
        packages = {}
        for name, version in sorted(fixture.EXPECTED[lock]):
            path = "node_modules/" + name
            if path in packages:
                path = "apps/client/" + path
            entry = {"version": version}
            if name == "is-number":
                entry["optional"] = True
            else:
                entry["dev"] = True
            if name == "strip-ansi":
                entry["dependencies"] = {"ansi-regex": "^5.0.1"}
            packages[path] = entry
        (cwd / "package-lock.json").write_text(json.dumps({"packages": packages}))
        return subprocess.CompletedProcess(args, 0)

    def test_isolated_commands_and_exact_fixture_tree(self):
        with patch.object(fixture.subprocess, "run", side_effect=self.fake_run):
            target, paths = fixture.generate_fixture(self.work, self.node, self.cli)
        self.assertEqual(set(paths), set(fixture.MANIFESTS) | set(fixture.EXPECTED))
        self.assertEqual(len(self.calls), 5)
        for args, kwargs in self.calls:
            self.assertEqual(args[0], str(self.node))
            self.assertEqual(set(kwargs["env"]), {"PATH", "HOME", "TMPDIR", "LANG", "CI"})
            self.assertEqual(kwargs["env"]["HOME"], str(self.work / "home"))
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
        for index, (args, kwargs) in enumerate(self.calls[2:]):
            self.assertEqual(args[1:3], [str(self.cli), "install"])
            self.assertTrue({"--package-lock-only=true", "--package-lock=true", "--lockfile-version=3",
                             "--ignore-scripts=true", "--audit=false", "--fund=false", "--include=dev",
                             "--include=optional", "--include=peer", "--strict-ssl=true",
                             "--registry=https://registry.npmjs.org/", "--replace-registry-host=never",
                             "--userconfig=" + str(self.work / "user.npmrc"),
                             "--globalconfig=" + str(self.work / "global.npmrc"),
                             "--cache=" + str(self.work / "npm-cache"),
                             "--workspaces=" + ("true" if index == 0 else "false")} <= set(args))
            self.assertEqual("--include-workspace-root=true" in args, index == 0)
            self.assertEqual(kwargs["timeout"], 90)
            self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
            self.assertEqual(kwargs["cwd"].parent, self.work)
        self.assertEqual((self.work / "user.npmrc").read_bytes(), b"")
        self.assertEqual((self.work / "global.npmrc").read_bytes(), b"")
        fixture.verify_generated_metadata(target)

    def test_wrong_version_and_failed_npm_stop_generation(self):
        def wrong(args, **kwargs):
            return subprocess.CompletedProcess(args, 0, stdout="v23.0.0\n")
        with patch.object(fixture.subprocess, "run", side_effect=wrong):
            with self.assertRaisesRegex(fixture.FixtureError, "Unexpected fixture Node/npm version"):
                fixture.generate_fixture(self.work, self.node, self.cli)
        self.assertFalse((self.work / "fixture").exists())
        with tempfile.TemporaryDirectory(dir=self.work) as path:
            work = Path(path)
            def failed(args, **kwargs):
                if args[-1] == "--version":
                    return self.fake_run(args, **kwargs)
                return subprocess.CompletedProcess(args, 1)
            with patch.object(fixture.subprocess, "run", side_effect=failed):
                with self.assertRaisesRegex(fixture.FixtureError, "registry lock generation failed"):
                    fixture.generate_fixture(work, self.node, self.cli)
            self.assertFalse((work / "generation-0").exists())

    def test_unexpected_tree_and_manifest_mutation_rejected(self):
        with patch.object(fixture.subprocess, "run", side_effect=self.fake_run):
            target, _ = fixture.generate_fixture(self.work, self.node, self.cli)
        for relative, kind in (("node_modules", "dir"), ("unexpected", "file"), ("linked", "symlink")):
            path = target / relative
            if kind == "dir":
                path.mkdir()
            elif kind == "file":
                path.write_bytes(b"unexpected")
            else:
                path.symlink_to(target / "package.json")
            with self.subTest(kind=kind), self.assertRaises(fixture.FixtureError):
                fixture.check_tree(target, fixture.MANIFESTS, fixture.EXPECTED)
            path.rmdir() if kind == "dir" else path.unlink()
        manifest = target / "package.json"
        original = manifest.read_bytes()
        manifest.write_bytes(b"{}")
        with self.assertRaisesRegex(fixture.FixtureError, "changed a fixed fixture manifest"):
            fixture.check_tree(target, fixture.MANIFESTS, fixture.EXPECTED)
        manifest.write_bytes(original)
        (target / "package-lock.json").unlink()
        with self.assertRaisesRegex(fixture.FixtureError, "Missing registry fixture"):
            fixture.check_tree(target, fixture.MANIFESTS, fixture.EXPECTED)

    def test_generated_metadata_is_not_optional_evidence(self):
        with patch.object(fixture.subprocess, "run", side_effect=self.fake_run):
            target, _ = fixture.generate_fixture(self.work, self.node, self.cli)
        path = target / "package-lock.json"
        original = json.loads(path.read_text())
        for name, fields in (("lodash", {"dev": False}), ("is-number", {"optional": False}),
                             ("strip-ansi", {"dependencies": {}}), ("typescript", {"version": "5.8.0"})):
            data = copy.deepcopy(original)
            data["packages"]["node_modules/" + name].update(fields)
            path.write_text(json.dumps(data))
            with self.subTest(name=name), self.assertRaises(fixture.FixtureError):
                fixture.verify_generated_metadata(target)
        path.write_text(json.dumps(original))
        fixture.verify_generated_metadata(target)

    def test_orchestration_requires_exact_graph_and_independent_advisories(self):
        for mode in ("good", "graph-extra", "local-extra", "graph-error", "scan-error", "report-extra",
                     "report-advisory", "verify-error", "wrong-advisory", "count-mismatch"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(dir=self.work) as path:
                work = Path(path)
                scanned, reports, verified = [], [], []
                def inventory(target, paths, **kwargs):
                    self.assertEqual(set(paths), set(fixture.MANIFESTS) | set(fixture.EXPECTED))
                    self.assertEqual(kwargs, {"npm_manager": fixture.MANAGER, "standalone_manifests": [fixture.STANDALONE]})
                    if mode == "graph-error":
                        raise ValueError("untrusted text")
                    expected = copy.deepcopy(fixture.EXPECTED)
                    if mode == "graph-extra":
                        expected["package-lock.json"].add(("foreign", "1.0.0"))
                    local = copy.deepcopy(fixture.EXPECTED_LOCAL)
                    if mode == "local-extra":
                        local["tools/independent/package-lock.json"].add(("foreign", "1.0.0"))
                    return expected, local
                def scanner(binary, scanwork, target, kind):
                    scanned.append(kind)
                    self.assertEqual(scanwork, work / "scanner")
                    self.assertEqual(binary, self.binary)
                    self.assertEqual(kind, "vuln")
                    if mode == "scan-error":
                        raise RuntimeError("untrusted text")
                    rows = [{"Target": lock, "Class": "lang-pkgs", "Type": "npm",
                             "Packages": [{"Name": n, "Version": v}
                                          for n, v in sorted(pairs | fixture.EXPECTED_LOCAL[lock])],
                             "Vulnerabilities": [{"VulnerabilityID": "FIXTURE-001", "PkgName": "lodash",
                                                  "InstalledVersion": fixture.ADVISORIES[lock], "Severity": "HIGH"}]}
                            for lock, pairs in fixture.EXPECTED.items()]
                    if mode == "report-extra":
                        rows[1]["Packages"].append({"Name": "lodash", "Version": "4.17.18"})
                    if mode == "report-advisory":
                        rows[2]["Vulnerabilities"][0]["InstalledVersion"] = "4.17.20"
                    report = {"SchemaVersion": 2, "ArtifactType": "filesystem",
                              "ArtifactName": str(target), "Results": rows}
                    reports.append(report)
                    return report
                def verify(report, target, expected):
                    verified.append(True)
                    self.assertIs(report, reports[0])
                    self.assertEqual(expected, fixture.EXPECTED)
                    if mode == "verify-error":
                        raise ValueError("untrusted text")
                    evidence = {lock: [(("lodash", version), "HIGH")] for lock, version in fixture.ADVISORIES.items()}
                    if mode == "wrong-advisory":
                        evidence["tools/independent/package-lock.json"] = [(("lodash", "4.17.20"), "HIGH")]
                    if mode == "count-mismatch":
                        evidence["package-lock.json"].append((("lodash", "4.17.20"), "LOW"))
                    return evidence
                with patch.object(fixture.subprocess, "run", side_effect=self.fake_run):
                    if mode == "good":
                        fixture.run_fixture(work, self.node, self.cli, self.binary, inventory, verify_npm_report,
                                            {"scanner": scanner, "verify_multi_root_fixture": verify})
                    else:
                        with self.assertRaises(fixture.FixtureError):
                            fixture.run_fixture(work, self.node, self.cli, self.binary, inventory, verify_npm_report,
                                                {"scanner": scanner, "verify_multi_root_fixture": verify})
                early = {"graph-extra", "local-extra", "graph-error"}
                self.assertEqual(scanned, [] if mode in early else ["vuln"])
                self.assertEqual(verified, [] if mode in early | {"scan-error", "report-extra", "report-advisory"}
                                 else [True])

    def test_pinned_policy_extraction_never_executes_entrypoint(self):
        path = self.work / ".github/workflows/security-baseline.yml"
        path.parent.mkdir(parents=True)
        raw = ("          python3 -I - <<'PY'\n"
               "          class GateError(Exception): pass\n"
               "          def require(condition, message): pass\n"
               "          def package_identity(*args): pass\n"
               "          def scanner(*args): return 'selected scanner'\n"
               "          def verify_multi_root_fixture(*args): pass\n"
               "          raise RuntimeError('must never execute')\n"
               "          PY\n").encode()
        path.write_bytes(raw)
        with self.assertRaisesRegex(fixture.FixtureError, "baseline identity changed"):
            fixture.load_scanner_policy(self.work)
        with patch.object(fixture, "BASELINE_BLOB", fixture.blob_id(raw)):
            policy = fixture.load_scanner_policy(self.work)
            self.assertEqual(policy["scanner"](), "selected scanner")
            path.write_bytes(raw.replace(b"def scanner", b"def other"))
            with self.assertRaisesRegex(fixture.FixtureError, "baseline identity changed"):
                fixture.load_scanner_policy(self.work)
        broken = path.read_bytes()
        with patch.object(fixture, "BASELINE_BLOB", fixture.blob_id(broken)):
            with self.assertRaisesRegex(fixture.FixtureError, "definitions unavailable"):
                fixture.load_scanner_policy(self.work)


if __name__ == "__main__":
    unittest.main()
