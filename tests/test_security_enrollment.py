import base64
import json
import sys
from pathlib import Path
import unittest
from contextlib import redirect_stdout
from io import StringIO

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from repository_setup import SetupError
from security_enrollment import CENTRAL, CALLER, CHECK, classify_caller, cli, git_blob, inspect, render

REF = "a" * 40
HEAD = "b" * 40
REPO = "example/project"

class FakeGitHub:
    def __init__(self, *, caller=None, rule=None, fork=False, truncated=False,
                 caller_type="blob", caller_mode="100644", content=None,
                 content_sha=None, branch_shas=None):
        self.caller = caller
        self.rule = rule
        self.fork = fork
        self.truncated = truncated
        self.caller_type = caller_type
        self.caller_mode = caller_mode
        self.content = caller if content is None else content
        self.content_sha = content_sha
        self.branch_shas = list(branch_shas or (HEAD, HEAD))
        self.branch_reads = 0
        self.paths = []
    def get(self, path):
        self.paths.append(path)
        root = f"repos/{REPO}"
        if path == f"repos/{CENTRAL}/contents/.github/workflows/security-baseline.yml?ref={REF}":
            return {"type": "file"}
        if path == root:
            return {"default_branch": "main", "fork": self.fork}
        if path == root + "/branches/main":
            sha = self.branch_shas[min(self.branch_reads, len(self.branch_shas) - 1)]
            self.branch_reads += 1
            return {"commit": {"sha": sha}}
        if path == root + f"/git/trees/{HEAD}?recursive=1":
            entries = []
            if self.caller:
                entries.append({"path": CALLER, "type": self.caller_type,
                                "mode": self.caller_mode,
                                "sha": git_blob(self.caller.encode(), len(HEAD))})
            return {"truncated": self.truncated, "tree": entries}
        if path == root + f"/contents/{CALLER}?ref={HEAD}":
            if self.content is None:
                raise AssertionError(path)
            content = self.content.encode()
            return {"type": "file", "path": CALLER, "encoding": "base64",
                    "sha": self.content_sha or git_blob(content, len(HEAD)),
                    "content": base64.b64encode(content).decode()}
        if path == root + "/rulesets?per_page=100":
            return [{"id": 1}] if self.rule else []
        if path == root + "/rulesets/1":
            return self.rule
        raise AssertionError(path)

def rule(bypass=None, app=15368, strict=True):
    return {"enforcement": "active", "target": "branch",
            "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
            "bypass_actors": [] if bypass is None else bypass,
            "rules": [{"type": "required_status_checks", "parameters": {
                "strict_required_status_checks_policy": strict,
                "required_status_checks": [{"context": CHECK, "integration_id": app}]}}]}

class SecurityEnrollmentTest(unittest.TestCase):
    def test_round_trip_and_trigger(self):
        for profile in ("source", "npm", "npm-multi", "composer", "composer-npm", "pnpm", "npm-pnpm"):
            for trigger in ("push", "marker"):
                for weekly in (False, True):
                    text = render(REF, profile, trigger, weekly)
                    self.assertEqual(classify_caller(text, REF), (profile, trigger, weekly))
                    self.assertEqual(".github/branch-ci-trigger" in text, trigger == "marker")
                    self.assertEqual("schedule:" in text, weekly)
                    self.assertNotIn("secrets: inherit", text)
                    self.assertNotIn("pull_request_target", text)
                    self.assertEqual("npm-policy-ref:" in text, profile == "npm-multi")
    def test_bad_ref_and_drift(self):
        with self.assertRaises(ValueError):
            render("main", "source", "push")
        with self.assertRaises(ValueError):
            render(REF, "unknown", "push")
        self.assertIsNone(classify_caller(render(REF, "source", "push"), "c" * 40))
        self.assertIsNone(classify_caller(render(REF, "source", "push") + "    if: false\n", REF))
    def test_inventory_states(self):
        caller = render(REF, "composer-npm", "marker")
        self.assertEqual(inspect(FakeGitHub(), REPO, REF)["status"], "NO_CANONICAL_CALLER")
        self.assertEqual(inspect(FakeGitHub(caller=caller), REPO, REF)["status"], "CALLER_ONLY")
        self.assertEqual(inspect(FakeGitHub(caller=caller, rule=rule()), REPO, REF)["status"], "RULESET_DECLARED")
        for r in (rule(bypass=[{"actor_id": 1}]), rule(app=1), rule(strict=False)):
            self.assertEqual(inspect(FakeGitHub(caller=caller, rule=r), REPO, REF)["status"], "CALLER_ONLY")
        self.assertEqual(inspect(FakeGitHub(caller=caller + "# changed\n"), REPO, REF)["status"], "DRIFT_OR_CUSTOM")
        self.assertEqual(inspect(FakeGitHub(fork=True), REPO, REF)["status"], "MANUAL_SCOPE")

    def test_caller_blob_matches_main_tree_and_regular_file(self):
        caller = render(REF, "npm-multi", "push")
        self.assertEqual(inspect(FakeGitHub(caller=caller), REPO, REF)["profile"], "npm-multi")
        self.assertEqual(inspect(FakeGitHub(caller=caller, caller_type="commit"), REPO, REF)["status"],
                         "DRIFT_OR_CUSTOM")
        self.assertEqual(inspect(FakeGitHub(caller=caller, caller_mode="120000"), REPO, REF)["status"],
                         "DRIFT_OR_CUSTOM")
        with self.assertRaises(SetupError):
            inspect(FakeGitHub(caller=caller, content=caller + "# changed\n"), REPO, REF)
        with self.assertRaises(SetupError):
            inspect(FakeGitHub(caller=caller, content_sha="f" * 40), REPO, REF)

    def test_main_moving_during_enrollment_readback_is_unknown(self):
        caller = render(REF, "source", "marker")
        gh = FakeGitHub(caller=caller, branch_shas=(HEAD, "c" * 40))
        with self.assertRaises(SetupError):
            inspect(gh, REPO, REF)

    def test_cli_marks_unverified_caller_unknown_without_writes(self):
        caller = render(REF, "source", "push")
        gh = FakeGitHub(caller=caller, content=caller + "# changed\n")
        output = StringIO()
        with redirect_stdout(output):
            code = cli(["audit", "--ref", REF, "--repository", REPO], client=gh)
        report = json.loads(output.getvalue())
        self.assertEqual(code, 2)
        self.assertTrue(report["read_only"])
        self.assertEqual(report["repositories"][0]["status"], "UNKNOWN")
        self.assertTrue(all("/contents/" not in path or "?ref=" in path for path in gh.paths))

    def test_truncated_tree_not_clean(self):
        with self.assertRaises(SetupError):
            inspect(FakeGitHub(truncated=True), REPO, REF)

if __name__ == "__main__":
    unittest.main()
