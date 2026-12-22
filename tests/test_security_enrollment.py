import base64
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from security_enrollment import CALLER, CHECK, classify_caller, inspect, render

REF = "a" * 40
HEAD = "b" * 40
REPO = "example/project"

class FakeGitHub:
    def __init__(self, *, caller=None, rule=None, fork=False, truncated=False):
        self.caller = caller
        self.rule = rule
        self.fork = fork
        self.truncated = truncated
        self.paths = []
    def get(self, path):
        self.paths.append(path)
        root = f"repos/{REPO}"
        if path == root:
            return {"default_branch": "main", "fork": self.fork}
        if path == root + "/branches/main":
            return {"commit": {"sha": HEAD}}
        if path == root + f"/git/trees/{HEAD}?recursive=1":
            return {"truncated": self.truncated, "tree": [{"path": CALLER}] if self.caller else []}
        if path == root + f"/contents/{CALLER}?ref={HEAD}":
            return {"encoding": "base64", "content": base64.b64encode(self.caller.encode()).decode()}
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
    def test_truncated_tree_not_clean(self):
        from repository_setup import SetupError
        with self.assertRaises(SetupError):
            inspect(FakeGitHub(truncated=True), REPO, REF)

if __name__ == "__main__":
    unittest.main()
