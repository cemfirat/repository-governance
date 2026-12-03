import base64
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from security_drift import CENTRAL, SCANNER, EvidenceError, cli, git_blob, inspect, parse_manifest

REF = "a" * 40
HEAD = "b" * 40
PATH = ".github/workflows/validate.yml"
SCAN = b"reviewed scanner workflow\n"


def fixture(local=False):
    repo = CENTRAL if local else "example/project"
    caller = ("./" + SCANNER if local else CENTRAL + "/" + SCANNER + "@" + REF)
    source = (f"    uses: {caller}\n      profile: source\n").encode()
    record = {"repository": repo, "path": PATH, "blob": git_blob(source), "workflow_id": 1,
              "rule_id": 2, "checks": ["Gate", "Other"], "gate": "Gate", "profile": "source",
              "scanner_ref": REF, "scanner_blob": git_blob(SCAN), "local_scanner": local,
              "review_pending": False}
    prefix = f"repos/{repo}"
    def file(path, raw):
        return {"type": "file", "path": path, "encoding": "base64", "sha": git_blob(raw),
                "content": base64.b64encode(raw).decode()}
    data = {prefix: {"full_name": repo, "fork": False, "archived": False, "disabled": False, "default_branch": "main"},
            prefix + "/branches/main": {"commit": {"sha": HEAD}},
            prefix + f"/git/trees/{HEAD}?recursive=1": {"truncated": False, "tree": [
                {"path": PATH, "type": "blob", "mode": "100644", "sha": record["blob"]}]},
            prefix + f"/contents/{PATH}?ref={HEAD}": file(PATH, source),
            f"repos/{CENTRAL}/contents/{SCANNER}?ref={REF}": file(SCANNER, SCAN),
            prefix + f"/contents/{SCANNER}?ref={HEAD}": file(SCANNER, SCAN),
            prefix + "/actions/workflows/1": {"id": 1, "path": PATH, "state": "active"},
            prefix + "/rulesets/2": {"id": 2, "enforcement": "active", "target": "branch", "bypass_actors": [],
                "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
                "rules": [{"type": "pull_request"}, {"type": "required_status_checks", "parameters": {
                    "strict_required_status_checks_policy": True, "do_not_enforce_on_create": False,
                    "required_status_checks": [{"context": c, "integration_id": 15368} for c in record["checks"]]}}]}}
    return record, data, prefix


class DriftTest(unittest.TestCase):
    def test_exact_external_and_local(self):
        for local in (False, True):
            r, data, _ = fixture(local)
            self.assertEqual(inspect(data.__getitem__, r)["status"], "CONFIG_MATCH")
            r["review_pending"] = True
            self.assertEqual(inspect(data.__getitem__, r)["status"], "REVIEW_PENDING")

    def test_changed_or_removed_workflow(self):
        for change in ([], [{"path": PATH, "sha": "f" * 40, "type": "blob", "mode": "100644"}],
                       [{"path": PATH, "sha": "f" * 40, "type": "blob", "mode": "120000"}]):
            r, d, p = fixture()
            d[p + f"/git/trees/{HEAD}?recursive=1"]["tree"] = change
            self.assertEqual(inspect(d.__getitem__, r)["status"], "DRIFT")

    def test_disabled_workflow(self):
        r, d, p = fixture()
        d[p + "/actions/workflows/1"]["state"] = "disabled_manually"
        self.assertEqual(inspect(d.__getitem__, r)["status"], "DRIFT")

    def test_weakened_rule(self):
        for mutation in ("bypass", "app", "missing", "strict", "on_create", "no_pr", "scope"):
            r, d, p = fixture()
            rule = d[p + "/rulesets/2"]
            params = rule["rules"][1]["parameters"]
            if mutation == "bypass": rule["bypass_actors"] = [{"actor_id": 1}]
            if mutation == "app": params["required_status_checks"][0]["integration_id"] = 1
            if mutation == "missing": params["required_status_checks"].pop()
            if mutation == "strict": params["strict_required_status_checks_policy"] = False
            if mutation == "on_create": params["do_not_enforce_on_create"] = True
            if mutation == "no_pr": rule["rules"].pop(0)
            if mutation == "scope": rule["conditions"]["ref_name"]["include"] = ["~ALL"]
            self.assertEqual(inspect(d.__getitem__, r)["status"], "DRIFT", mutation)

    def test_blob_and_scope_incomplete(self):
        r, d, p = fixture()
        for key in (p + "/actions/workflows/1", p + f"/git/trees/{HEAD}?recursive=1"):
            bad = copy.deepcopy(d)
            del bad[key]
            self.assertEqual(inspect(bad.__getitem__, r)["status"], "UNKNOWN")
        d[p + f"/contents/{PATH}?ref={HEAD}"]["content"] = "YQ=="
        self.assertEqual(inspect(d.__getitem__, r)["status"], "UNKNOWN")

    def test_local_scanner_drift(self):
        r, d, p = fixture(True)
        changed = b"different reusable workflow\n"
        f = d[p + f"/contents/{SCANNER}?ref={HEAD}"]
        f.update(sha=git_blob(changed), content=base64.b64encode(changed).decode())
        self.assertEqual(inspect(d.__getitem__, r)["status"], "DRIFT")

    def test_main_race(self):
        r, d, p = fixture()
        calls = 0
        def get(key):
            nonlocal calls
            if key == p + "/branches/main":
                calls += 1
                if calls > 1: return {"commit": {"sha": "f" * 40}}
            return d[key]
        self.assertEqual(inspect(get, r)["status"], "UNKNOWN")

    def test_manifest_validation(self):
        r, _, _ = fixture()
        self.assertEqual(parse_manifest({"schema": 1, "records": [r]}), [r])
        for field, value in (("blob", "main"), ("path", "../validate.yml"), ("rule_id", True),
                             ("gate", "Absent"), ("local_scanner", True), ("profile", "other")):
            with self.assertRaises(EvidenceError):
                parse_manifest({"schema": 1, "records": [dict(r, **{field: value})]})
        with self.assertRaises(EvidenceError):
            parse_manifest({"schema": 1, "records": [r, r]})

    def test_cli_exit_codes_and_no_calls_on_invalid(self):
        r, d, _ = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "manifest.json"
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                for pending, code in ((False, 0), (True, 2)):
                    r["review_pending"] = pending
                    file.write_text(json.dumps({"schema": 1, "records": [r]}))
                    self.assertEqual(cli(["--manifest", str(file)], d.__getitem__), code)
                file.write_text('{"schema":1,"schema":1,"records":[]}')
                self.assertEqual(cli(["--manifest", str(file)], lambda _: self.fail("remote call")), 1)


if __name__ == "__main__":
    unittest.main()
