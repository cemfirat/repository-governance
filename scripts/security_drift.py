#!/usr/bin/env python3
"""Read-only comparison against privately reviewed embedded security gate evidence."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

CENTRAL = "cemfirat/repository-governance"
SCANNER = ".github/workflows/security-baseline.yml"
SHA = re.compile(r"[0-9a-f]{40}")
OBJECT_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
WORKFLOW = re.compile(r"\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml")
FIELDS = {"repository", "path", "blob", "workflow_id", "rule_id", "checks",
          "gate", "scanner_ref", "scanner_blob", "local_scanner", "review_pending"}
PROFILES = {"source", "npm", "npm-multi", "composer", "composer-npm", "pnpm", "npm-pnpm"}
APP_ID = 15368


class EvidenceError(Exception):
    """Evidence could not be verified; never count as a match."""


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def valid_sha(value):
    return isinstance(value, str) and SHA.fullmatch(value) is not None


def valid_object_id(value):
    return isinstance(value, str) and OBJECT_ID.fullmatch(value) is not None


def valid_id(value):
    return type(value) is int and value > 0


def valid_check(value):
    return isinstance(value, str) and 0 < len(value) <= 256 and value == value.strip() and value.isprintable()


def parse_manifest(data):
    require(isinstance(data, dict) and set(data) == {"schema", "records"}
            and type(data["schema"]) is int and data["schema"] == 1,
            "Unsupported manifest schema")
    records = data["records"]
    require(isinstance(records, list) and 0 < len(records) <= 1000, "Invalid record list")
    seen = set()
    for r in records:
        require(isinstance(r, dict) and set(r) == FIELDS | {"profile"}, "Invalid record fields")
        repo = r["repository"]
        require(isinstance(repo, str) and REPO.fullmatch(repo), "Invalid repository")
        require(repo.lower() not in seen, "Duplicate repository")
        seen.add(repo.lower())
        require(isinstance(r["path"], str) and WORKFLOW.fullmatch(r["path"])
                and r["path"] != SCANNER, "Invalid workflow path")
        require(valid_object_id(r["blob"]) and all(valid_sha(r[k]) for k in ("scanner_ref", "scanner_blob")),
                "Invalid Git object identity")
        require(valid_id(r["workflow_id"]) and valid_id(r["rule_id"]), "Invalid GitHub IDs")
        require(type(r["review_pending"]) is bool and type(r["local_scanner"]) is bool,
                "Invalid boolean field")
        require(not r["local_scanner"] or repo == CENTRAL and valid_sha(r["blob"]),
                "Local scanner only supported in SHA-1 central repository")
        require(isinstance(r["profile"], str) and r["profile"] in PROFILES, "Unsupported profile")
        checks = r["checks"]
        require(isinstance(checks, list) and 0 < len(checks) <= 100
                and all(valid_check(c) for c in checks) and len(set(checks)) == len(checks),
                "Invalid expected check set")
        require(valid_check(r["gate"]) and r["gate"] in checks, "Gate absent from expected checks")
    return records


def git_blob(data, object_id_length=40):
    algorithms = {40: hashlib.sha1, 64: hashlib.sha256}
    require(object_id_length in algorithms, "Unsupported Git object format")
    return algorithms[object_id_length](b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


def read_blob(get, repo, path, ref):
    require(valid_object_id(ref), "Invalid Git commit identity")
    result = get(f"repos/{repo}/contents/{path}?ref={ref}")
    require(isinstance(result, dict) and result.get("type") == "file"
            and result.get("path") == path and result.get("encoding") == "base64"
            and valid_object_id(result.get("sha")) and len(result["sha"]) == len(ref),
            "File evidence unavailable or Git object format mismatch")
    raw = base64.b64decode("".join(result["content"].split()), validate=True)
    require(git_blob(raw, len(ref)) == result["sha"], "Git blob identity mismatch")
    return result["sha"], raw.decode("utf-8")


def strict_rule(rule, r):
    if not isinstance(rule, dict):
        return False
    if (rule.get("id") != r["rule_id"] or rule.get("enforcement") != "active"
            or rule.get("target") != "branch" or rule.get("bypass_actors") != []
            or rule.get("conditions") != {"ref_name": {"include": ["refs/heads/main"], "exclude": []}}):
        return False
    rules = rule.get("rules", [])
    if len([x for x in rules if x.get("type") == "pull_request"]) != 1:
        return False
    matches = [x for x in rules if x.get("type") == "required_status_checks"]
    if len(matches) != 1:
        return False
    params = matches[0].get("parameters", {})
    checks = params.get("required_status_checks", [])
    return (params.get("strict_required_status_checks_policy") is True
            and params.get("do_not_enforce_on_create") is False
            and len(checks) == len(r["checks"])
            and all(c.get("integration_id") == APP_ID and valid_check(c.get("context")) for c in checks)
            and {c["context"] for c in checks} == set(r["checks"]))


def inspect(get, r):
    repo = r["repository"]
    row = {"repository": repo, "profile": r["profile"], "review_pending": r["review_pending"]}
    try:
        meta = get(f"repos/{repo}")
        require(meta.get("full_name", "").lower() == repo.lower(), "Repository identity mismatch")
        require(meta.get("fork") is False and meta.get("archived") is False
                and meta.get("disabled") is False and meta.get("default_branch") == "main",
                "Repository outside recorded scope")
        head = get(f"repos/{repo}/branches/main")["commit"]["sha"]
        require(valid_object_id(head), "Invalid main commit")
        row["sha"] = head
        if len(head) != len(r["blob"]):
            return dict(row, status="DRIFT", reason="Recorded Git object format differs")
        tree = get(f"repos/{repo}/git/trees/{head}?recursive=1")
        require(tree.get("truncated") is False and isinstance(tree.get("tree"), list), "Incomplete Git tree")
        entries = [e for e in tree["tree"] if e.get("path") == r["path"]]
        if len(entries) != 1 or entries[0].get("type") != "blob" or entries[0].get("mode") not in ("100644", "100755") or entries[0].get("sha") != r["blob"]:
            return dict(row, status="DRIFT", reason="Recorded workflow blob changed or missing")
        sha, text = read_blob(get, repo, r["path"], head)
        require(sha == r["blob"], "Workflow tree/content evidence differs")
        scanner_sha, _ = read_blob(get, CENTRAL, SCANNER, r["scanner_ref"])
        if scanner_sha != r["scanner_blob"]:
            return dict(row, status="DRIFT", reason="Recorded central scanner identity differs")
        expected = "./" + SCANNER if r["local_scanner"] else CENTRAL + "/" + SCANNER + "@" + r["scanner_ref"]
        # The fingerprint is the authority for reviewed YAML; these literal sanity checks
        # are not a YAML parser or proof of the gate's semantics.
        if f"    uses: {expected}\n" not in text or f"      profile: {r['profile']}\n" not in text:
            return dict(row, status="DRIFT", reason="Recorded caller or profile differs")
        if r["local_scanner"]:
            actual, _ = read_blob(get, repo, SCANNER, head)
            if actual != scanner_sha:
                return dict(row, status="DRIFT", reason="Local reusable scanner changed")
        workflow = get(f"repos/{repo}/actions/workflows/{r['workflow_id']}")
        if (workflow.get("id") != r["workflow_id"] or workflow.get("path") != r["path"]
                or workflow.get("state") != "active"):
            return dict(row, status="DRIFT", reason="Workflow not active at recorded path")
        if not strict_rule(get(f"repos/{repo}/rulesets/{r['rule_id']}"), r):
            return dict(row, status="DRIFT", reason="Recorded strict GitHub Actions merge gate differs")
        require(get(f"repos/{repo}/branches/main")["commit"]["sha"] == head,
                "Main changed during readback")
        return dict(row, status="REVIEW_PENDING" if r["review_pending"] else "CONFIG_MATCH",
                    reason="Recorded workflow, scanner and ruleset match; not a current scan or merge-blockade proof")
    except (EvidenceError, KeyError, TypeError, ValueError, AttributeError, OSError, subprocess.SubprocessError):
        return dict(row, status="UNKNOWN", reason="Readback or evidence incomplete; manual review required")


def github_get(path):
    result = subprocess.run(["gh", "api", "--method", "GET", path], capture_output=True,
                            text=True, timeout=60, check=False)
    require(result.returncode == 0, "GitHub read failed")
    return json.loads(result.stdout)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON key")
        result[key] = value
    return result


def cli(argv=None, get=github_get):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, help="Trusted private JSON file, not a workflow-generated artifact")
    args = parser.parse_args(argv)
    try:
        data = json.loads(Path(args.manifest).read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        records = parse_manifest(data)
    except (EvidenceError, OSError, ValueError):
        print("Invalid or unreadable private drift manifest; no remote reads or writes made", file=sys.stderr)
        return 1
    rows = [inspect(get, r) for r in records]
    print(json.dumps({"read_only": True, "scope": "manifest records only", "repositories": rows},
                     indent=2, ensure_ascii=False))
    return 0 if all(row["status"] == "CONFIG_MATCH" for row in rows) else 2


if __name__ == "__main__":
    sys.exit(cli())
