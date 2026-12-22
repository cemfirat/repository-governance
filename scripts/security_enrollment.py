#!/usr/bin/env python3
"""Render or audit a version-pinned security caller; never write GitHub state."""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import sys
from urllib.parse import quote

from repository_setup import GitHub, SetupError, REPO_PATTERN, GITHUB_ACTIONS_APP_ID, required_checks, verify_main_target

CENTRAL = "cemfirat/repository-governance"
CALLER = ".github/workflows/security-baseline.yml"
PROFILES = ("source", "npm", "npm-multi", "composer", "composer-npm", "pnpm", "npm-pnpm")
TRIGGERS = ("push", "marker")
CHECK = "Security baseline / Scan source"
OBJECT_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")

def render(ref: str, profile: str, trigger: str, weekly: bool = False) -> str:
    if not re.fullmatch(r"[0-9a-f]{40}", ref) or profile not in PROFILES or trigger not in TRIGGERS:
        raise ValueError("Require a full immutable commit SHA and supported profile/trigger")
    marker = "    paths:\n      - '.github/branch-ci-trigger'\n" if trigger == "marker" else ""
    schedule = "  schedule:\n    - cron: '17 5 * * 1'\n" if weekly else ""
    policy_ref = f"      npm-policy-ref: {ref}\n" if profile == "npm-multi" else ""
    return (
        "name: Application security baseline\n\non:\n  workflow_dispatch:\n"
        "  pull_request:\n    branches: [main]\n"
        "  push:\n    branches-ignore: [main]\n" + marker + schedule +
        "\npermissions:\n  contents: read\n\njobs:\n  security:\n"
        "    name: Security baseline\n"
        f"    uses: {CENTRAL}/.github/workflows/security-baseline.yml@{ref}\n"
        f"    with:\n      profile: {profile}\n" + policy_ref
    )

def git_blob(data: bytes, object_id_length: int) -> str:
    algorithms = {40: hashlib.sha1, 64: hashlib.sha256}
    if object_id_length not in algorithms:
        raise SetupError("Unsupported Git object format")
    digest = algorithms[object_id_length]()
    digest.update(b"blob " + str(len(data)).encode("ascii") + b"\0" + data)
    return digest.hexdigest()

def read_file(gh: GitHub, repo: str, sha: str, expected_blob: str) -> str:
    data = gh.get(f"repos/{repo}/contents/{CALLER}?ref={quote(sha, safe='')}")
    if (not isinstance(data, dict) or data.get("type") != "file"
            or data.get("path") != CALLER or data.get("encoding") != "base64"
            or data.get("sha") != expected_blob):
        raise SetupError("Caller contents unavailable")
    try:
        raw = base64.b64decode("".join(data["content"].split()), validate=True)
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SetupError("Caller contents are not UTF-8") from exc
    except (ValueError, KeyError, TypeError, binascii.Error) as exc:
        raise SetupError("Invalid caller contents") from exc
    if git_blob(raw, len(expected_blob)) != expected_blob:
        raise SetupError("Caller Git blob identity mismatch")
    return text

def classify_caller(text: str, ref: str) -> tuple[str, str, bool] | None:
    for profile in PROFILES:
        for trigger in TRIGGERS:
            for weekly in (False, True):
                if text == render(ref, profile, trigger, weekly):
                    return profile, trigger, weekly
    return None

def verify_main(gh: GitHub, repo: str, expected: str) -> None:
    current = gh.get(f"repos/{repo}/branches/main").get("commit", {}).get("sha")
    if current != expected:
        raise SetupError("Main changed during readback")

def inspect(gh: GitHub, repo: str, ref: str) -> dict:
    if not REPO_PATTERN.fullmatch(repo):
        raise SetupError("Invalid repository name")
    meta = gh.get(f"repos/{repo}")
    if meta.get("fork") or meta.get("archived") or meta.get("disabled") or meta.get("default_branch") != "main":
        return {"repository": repo, "status": "MANUAL_SCOPE", "reason": "fork, archived, disabled or different default branch"}
    head = gh.get(f"repos/{repo}/branches/main").get("commit", {}).get("sha")
    if not isinstance(head, str) or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", head):
        raise SetupError("Main SHA unavailable")
    tree = gh.get(f"repos/{repo}/git/trees/{head}?recursive=1")
    if tree.get("truncated") is not False or not isinstance(tree.get("tree"), list):
        raise SetupError("Incomplete tree")
    callers = [entry for entry in tree["tree"] if entry.get("path") == CALLER]
    if not callers:
        verify_main(gh, repo, head)
        return {"repository": repo, "sha": head, "status": "NO_CANONICAL_CALLER",
                "reason": "other security workflows may exist; inspect before enrollment"}
    if (len(callers) != 1 or callers[0].get("type") != "blob"
            or callers[0].get("mode") not in ("100644", "100755")):
        verify_main(gh, repo, head)
        return {"repository": repo, "sha": head, "status": "DRIFT_OR_CUSTOM",
                "reason": "caller is not one regular tracked file; review, never overwrite"}
    caller_blob = callers[0].get("sha")
    if not isinstance(caller_blob, str) or not OBJECT_ID.fullmatch(caller_blob) or len(caller_blob) != len(head):
        raise SetupError("Caller Git blob identity unavailable")
    content = read_file(gh, repo, head, caller_blob)
    config = classify_caller(content, ref)
    if config is None:
        verify_main(gh, repo, head)
        return {"repository": repo, "sha": head, "status": "DRIFT_OR_CUSTOM",
                "reason": "caller differs from pinned canonical templates; review, never overwrite"}
    profile, trigger, weekly = config
    row = {"repository": repo, "sha": head, "status": "CALLER_ONLY",
           "profile": profile, "trigger": trigger, "weekly": weekly, "required_check": CHECK}
    summaries = gh.get(f"repos/{repo}/rulesets?per_page=100")
    if not isinstance(summaries, list) or len(summaries) >= 100:
        raise SetupError("Incomplete ruleset list")
    for summary in summaries:
        rule = gh.get(f"repos/{repo}/rulesets/{int(summary['id'])}")
        if (rule.get("enforcement") == "active" and verify_main_target(rule)
                and rule.get("bypass_actors") == []):
            strict = [r for r in rule.get("rules", []) if r.get("type") == "required_status_checks"]
            if len(strict) == 1 and strict[0].get("parameters", {}).get("strict_required_status_checks_policy") is True:
                if any(c.get("context") == CHECK and c.get("integration_id") == GITHUB_ACTIONS_APP_ID
                       for c in required_checks(rule)):
                    row["status"] = "RULESET_DECLARED"
    verify_main(gh, repo, head)
    # Configuration readback is not proof of actual merge blocking or a current passed scan.
    return row

def cli(argv=None, client=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    make = sub.add_parser("render")
    make.add_argument("--ref", required=True)
    make.add_argument("--profile", required=True, choices=PROFILES)
    make.add_argument("--trigger", required=True, choices=TRIGGERS)
    make.add_argument("--weekly", action="store_true")
    audit = sub.add_parser("audit")
    audit.add_argument("--ref", required=True)
    selection = audit.add_mutually_exclusive_group(required=True)
    selection.add_argument("--all", action="store_true")
    selection.add_argument("--repository")
    audit.add_argument("--owner")
    audit.add_argument("--exclude", action="append", default=[], metavar="OWNER/REPO")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[0-9a-f]{40}", args.ref):
        parser.error("--ref must be a full lowercase commit SHA")
    if args.command == "render":
        print(render(args.ref, args.profile, args.trigger, args.weekly), end="")
        return 0
    gh = client or GitHub()
    try:
        # Validate that the reference contains the central workflow, not an arbitrary SHA.
        central = gh.get(f"repos/{CENTRAL}/contents/.github/workflows/security-baseline.yml?ref={args.ref}")
        if not isinstance(central, dict) or central.get("type") != "file":
            raise SetupError("Central workflow reference unavailable")
        if args.all:
            owner = args.owner or gh.get("user").get("login", "")
            if not re.fullmatch(r"[A-Za-z0-9_.-]+", owner):
                raise SetupError("Invalid owner")
            repos = gh.list_owned_repositories(owner)
            if len(repos) >= 1000 or any(r.split("/")[0].lower() != owner.lower() for r in repos):
                raise SetupError("Inventory incomplete or owner mismatch")
        else:
            if args.owner:
                parser.error("--owner applies only to --all")
            repos = [args.repository]
        rows = []
        for repo in repos:
            if repo.lower() in {r.lower() for r in args.exclude}:
                rows.append({"repository": repo, "status": "EXCLUDED"})
                continue
            try:
                rows.append(inspect(gh, repo, args.ref))
            except (SetupError, KeyError, ValueError, TypeError, AttributeError):
                rows.append({"repository": repo, "status": "UNKNOWN",
                             "reason": "API or evidence incomplete"})
        print(json.dumps({"reference": args.ref, "read_only": True, "repositories": rows},
                         indent=2, ensure_ascii=False))
        return 0 if all(r["status"] in ("RULESET_DECLARED", "MANUAL_SCOPE", "EXCLUDED")
                        for r in rows) else 2
    except SetupError:
        print("Security inventory unavailable; no changes made", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(cli())
