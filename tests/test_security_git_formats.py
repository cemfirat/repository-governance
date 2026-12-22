"""Read-only Git identity compatibility, with real synthetic Git repositories."""
import base64
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import security_drift as drift
import security_enrollment as enrollment
from repository_setup import SetupError

REPO = "example/project"
PATH = ".github/workflows/validate.yml"
PIN = "a" * 40
SCANNER = b"reviewed scanner workflow\n"


def git(root, *args, data=None):
    return subprocess.check_output(["git", "-C", str(root), *args], input=data,
                                   stderr=subprocess.DEVNULL).decode().strip()


def file_evidence(path, raw, width):
    return {"type": "file", "path": path, "encoding": "base64", "sha": drift.git_blob(raw, width),
            "content": base64.b64encode(raw).decode()}


def drift_fixture(width):
    head = "b" * width
    source = (f"    uses: {drift.CENTRAL}/{drift.SCANNER}@{PIN}\n      profile: source\n").encode()
    record = {"repository": REPO, "path": PATH, "blob": drift.git_blob(source, width),
              "workflow_id": 1, "rule_id": 2, "checks": ["Gate"], "gate": "Gate", "profile": "source",
              "scanner_ref": PIN, "scanner_blob": drift.git_blob(SCANNER), "local_scanner": False,
              "review_pending": False}
    prefix = f"repos/{REPO}"
    data = {prefix: {"full_name": REPO, "fork": False, "archived": False, "disabled": False, "default_branch": "main"},
            prefix + "/branches/main": {"commit": {"sha": head}},
            prefix + f"/git/trees/{head}?recursive=1": {"truncated": False, "tree": [
                {"path": PATH, "type": "blob", "mode": "100644", "sha": record["blob"]}]},
            prefix + f"/contents/{PATH}?ref={head}": file_evidence(PATH, source, width),
            f"repos/{drift.CENTRAL}/contents/{drift.SCANNER}?ref={PIN}": file_evidence(drift.SCANNER, SCANNER, 40),
            prefix + "/actions/workflows/1": {"id": 1, "path": PATH, "state": "active"},
            prefix + "/rulesets/2": {"id": 2, "enforcement": "active", "target": "branch", "bypass_actors": [],
                "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
                "rules": [{"type": "pull_request"}, {"type": "required_status_checks", "parameters": {
                    "strict_required_status_checks_policy": True, "do_not_enforce_on_create": False,
                    "required_status_checks": [{"context": "Gate", "integration_id": 15368}]}}]}}
    return record, data, prefix, head


class SecurityGitFormatsTest(unittest.TestCase):
    def test_native_git_hashes_and_direct_pin_audit(self):
        for fmt, width in (("sha1", 40), ("sha256", 64)):
            with self.subTest(format=fmt), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                git(root, "init", "-q", "--object-format=" + fmt)
                for raw in (b"", b"ordinary text\n", b"binary\x00\xff\n"):
                    self.assertEqual(drift.git_blob(raw, width), git(root, "hash-object", "--stdin", data=raw))
                path = root / PATH
                path.parent.mkdir(parents=True)
                path.write_text(f"jobs: {{build: {{steps: [{{uses: 'actions/checkout@{PIN}'}}]}}}}\n", encoding="utf-8")
                git(root, "add", ".")
                git(root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "fixture")
                head = git(root, "rev-parse", "HEAD")
                self.assertEqual(len(head), width)
                command = ["ruby", str(ROOT / "scripts/security-action-pins.rb"), "--repo", tmp, "--ref"]
                # The audit must use committed data, even when the working tree is dirty.
                path.write_text("jobs: {build: {steps: [{uses: actions/checkout@v4}]}}\n", encoding="utf-8")
                result = subprocess.run(command + [head], capture_output=True, check=True, text=True)
                self.assertEqual(json.loads(result.stdout)["counts"]["SHA"], 1)
                other = "c" * (64 if width == 40 else 40)
                self.assertEqual(subprocess.run(command + [other], capture_output=True).returncode, 1)
                # A 64-character external Action ref is not newly trusted by this change.
                path.write_text(f"jobs: {{build: {{steps: [{{uses: 'actions/checkout@{'c' * 64}'}}]}}}}\n", encoding="utf-8")
                git(root, "add", ".")
                git(root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "external reference")
                result = subprocess.run(command + [git(root, "rev-parse", "HEAD")], capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stdout)["counts"]["MUTABLE"], 1)

    def test_drift_both_formats_and_fail_closed(self):
        for width in (40, 64):
            with self.subTest(width=width):
                record, data, prefix, head = drift_fixture(width)
                self.assertEqual(drift.parse_manifest({"schema": 1, "records": [record]}), [record])
                self.assertEqual(drift.inspect(data.__getitem__, record)["status"], "CONFIG_MATCH")
                changed = dict(record, blob="f" * (64 if width == 40 else 40))
                self.assertEqual(drift.inspect(data.__getitem__, changed)["status"], "DRIFT")
                key = prefix + f"/contents/{PATH}?ref={head}"
                bad = copy.deepcopy(data)
                bad[key]["content"] = base64.b64encode(b"tampered").decode()
                self.assertEqual(drift.inspect(bad.__getitem__, record)["status"], "UNKNOWN")
                bad = copy.deepcopy(data)
                bad[key]["sha"] = "f" * (64 if width == 40 else 40)
                self.assertEqual(drift.inspect(bad.__getitem__, record)["status"], "UNKNOWN")
                for field in ("scanner_ref", "scanner_blob"):
                    with self.assertRaises(drift.EvidenceError):
                        drift.parse_manifest({"schema": 1, "records": [dict(record, **{field: "f" * 64})]})

    def test_enrollment_full_target_ids_only(self):
        prefix = f"repos/{REPO}"
        for head in ("b" * 40, "b" * 64):
            class FakeGitHub:
                def get(self, path):
                    if path == prefix:
                        return {"default_branch": "main", "fork": False}
                    if path == prefix + "/branches/main":
                        return {"commit": {"sha": head}}
                    if path == prefix + f"/git/trees/{head}?recursive=1":
                        return {"truncated": False, "tree": []}
                    raise AssertionError(path)
            result = enrollment.inspect(FakeGitHub(), REPO, PIN)
            self.assertEqual(result["status"], "NO_CANONICAL_CALLER")
            self.assertEqual(result["sha"], head)
        for head in ("b" * 39, "b" * 63, "b" * 65, "B" * 64):
            class BadGitHub:
                def get(self, path):
                    if path == prefix:
                        return {"default_branch": "main", "fork": False}
                    if path == prefix + "/branches/main":
                        return {"commit": {"sha": head}}
                    raise AssertionError(path)
            with self.assertRaises(SetupError):
                enrollment.inspect(BadGitHub(), REPO, PIN)
        with self.assertRaises(ValueError):
            enrollment.render("a" * 64, "source", "push")
        with self.assertRaises(drift.EvidenceError):
            drift.git_blob(b"data", 63)

    def test_enrollment_caller_blob_matches_both_git_object_formats(self):
        prefix = f"repos/{REPO}"
        for width in (40, 64):
            with self.subTest(width=width):
                head = "b" * width
                source = enrollment.render(PIN, "npm-multi", "marker").encode()
                blob = drift.git_blob(source, width)
                data = {
                    prefix: {"default_branch": "main", "fork": False},
                    prefix + "/branches/main": {"commit": {"sha": head}},
                    prefix + f"/git/trees/{head}?recursive=1": {"truncated": False, "tree": [
                        {"path": enrollment.CALLER, "type": "blob", "mode": "100644", "sha": blob}]},
                    prefix + f"/contents/{enrollment.CALLER}?ref={head}":
                        file_evidence(enrollment.CALLER, source, width),
                    prefix + "/rulesets?per_page=100": [],
                }
                class FakeGitHub:
                    def get(self, path):
                        return data[path]

                result = enrollment.inspect(FakeGitHub(), REPO, PIN)
                self.assertEqual(result["status"], "CALLER_ONLY")
                self.assertEqual(result["sha"], head)
                self.assertEqual(result["profile"], "npm-multi")


if __name__ == "__main__":
    unittest.main()
