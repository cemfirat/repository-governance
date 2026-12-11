"""Central CI only: generate and scan fixed npm lockfile fixtures.

Never call this from a reusable target scanner. No target manifests, settings,
credentials, or package code are used. npm resolves lock metadata only.
"""

import ast
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap

NODE = "22.16.0"
NPM = "10.9.2"
MANAGER = "npm@" + NPM
REGISTRY = "https://registry.npmjs.org/"
BASELINE_BLOB = "09aac0fe33019b370f0f1cffde050591c3317b52"
MAX_LOCK = 16 * 1024 * 1024
MEMBER = "apps/client/package.json"
INDEPENDENT = "tools/independent/package.json"
STANDALONE = "tools/empty/package.json"
MANIFESTS = {
    "package.json": {"name": "fixture-root", "version": "1.0.0", "private": True,
                     "packageManager": MANAGER, "workspaces": ["apps/*"],
                     "devDependencies": {"lodash": "4.17.20", "strip-ansi": "6.0.1"},
                     "optionalDependencies": {"is-number": "7.0.0"}},
    MEMBER: {"name": "@fixture/client", "version": "1.0.0", "private": True,
             "devDependencies": {"lodash": "4.17.19", "typescript": "5.8.0-beta"}},
    INDEPENDENT: {"name": "fixture-tools", "version": "1.0.0", "private": True,
                  "devDependencies": {"lodash": "4.17.18"}},
    STANDALONE: {"name": "fixture-empty", "version": "1.0.0", "private": True},
}
# Independent expected identities, not computed from npm or Trivy output.
EXPECTED = {
    "package-lock.json": {("lodash", "4.17.20"), ("lodash", "4.17.19"),
                          ("strip-ansi", "6.0.1"), ("ansi-regex", "5.0.1"),
                          ("is-number", "7.0.0"), ("typescript", "5.8.0-beta")},
    "apps/client/package-lock.json": {("lodash", "4.17.19"), ("typescript", "5.8.0-beta")},
    "tools/independent/package-lock.json": {("lodash", "4.17.18")},
}
EXPECTED_LOCAL = {lock: {("@fixture/client", "1.0.0")} if lock == "package-lock.json" else set()
                  for lock in EXPECTED}
ADVISORIES = {"package-lock.json": "4.17.20", "apps/client/package-lock.json": "4.17.19",
              "tools/independent/package-lock.json": "4.17.18"}


class FixtureError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise FixtureError(message)


def blob_id(raw):
    return hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()


def load_scanner_policy(repo):
    # This is the reviewed CENTRAL checkout, not a caller or target tree.
    # Retain exact pinned fixture-policy extraction, including the old wrapper.
    # The central entrypoint below selects the new bounded scanner explicitly.
    # A change to this pinned baseline requires a deliberate updated review.
    raw = (repo / ".github/workflows/security-baseline.yml").read_bytes()
    require(blob_id(raw) == BASELINE_BLOB, "Registry fixture baseline identity changed")
    marker = "          python3 -I - <<'PY'\n"
    end = "\n          PY\n"
    parts = raw.decode("utf-8").split(marker)
    require(len(parts) == 2, "Registry fixture baseline extraction failed")
    parts = parts[1].split(end)
    require(len(parts) == 2 and not parts[1].strip(), "Registry fixture baseline extraction failed")
    module = ast.parse(textwrap.dedent(parts[0]))
    names = {"GateError", "require", "package_identity", "scanner", "verify_multi_root_fixture"}
    selected = [n for n in module.body if isinstance(n, (ast.ClassDef, ast.FunctionDef)) and n.name in names]
    require(len(selected) == len(names) and {n.name for n in selected} == names,
            "Registry fixture baseline definitions unavailable")
    policy = dict(datetime=datetime, json=json, os=os, Path=Path, re=re, subprocess=subprocess)
    exec(compile(ast.Module(body=selected, type_ignores=[]), "<reviewed-fixture-policy>", "exec"), policy)
    return policy


def manifest_bytes(data):
    return (json.dumps(data, sort_keys=True, indent=2) + "\n").encode("utf-8")


def write_manifests(root, documents):
    root.mkdir(parents=True, exist_ok=False)
    for path, data in documents.items():
        dest = root / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(manifest_bytes(data))


def check_tree(root, documents, locks):
    paths = set(documents) | set(locks)
    dirs = {p.as_posix() for path in paths for p in Path(path).parents if p != Path(".")}
    found_files, found_dirs = set(), set()
    require(root.is_dir() and not root.is_symlink(), "Invalid registry fixture root")
    for path in root.rglob("*"):
        relative = path.relative_to(root).as_posix()
        mode = path.lstat().st_mode
        if stat.S_ISREG(mode):
            require(relative in paths and 0 < path.stat().st_size <= MAX_LOCK,
                    "Unexpected or oversized registry fixture file")
            found_files.add(relative)
        elif stat.S_ISDIR(mode):
            require(relative in dirs, "Unexpected registry fixture directory or installed package")
            found_dirs.add(relative)
        else:
            raise FixtureError("Nonregular registry fixture entry")
    require(found_files == paths and found_dirs == dirs, "Missing registry fixture file or directory")
    require(all((root / path).read_bytes() == manifest_bytes(data) for path, data in documents.items()),
            "Npm changed a fixed fixture manifest")
    return sorted(paths)


def fixture_snapshot(root, documents=MANIFESTS, locks=EXPECTED):
    """Fixed private generated tree consistency, not immutable target staging."""
    snapshot = {}
    for relative in check_tree(root, documents, locks):
        path = root / relative
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and 0 < info.st_size <= MAX_LOCK, "Invalid registry fixture snapshot entry")
        snapshot[relative] = (stat.S_IMODE(info.st_mode), hashlib.sha256(path.read_bytes()).digest())
    return snapshot


def npm_environment(work, node):
    for dirname in ("home", "tmp", "npm-cache"):
        (work / dirname).mkdir()
    for filename in ("user.npmrc", "global.npmrc"):
        (work / filename).write_bytes(b"")
    return {"PATH": str(node.parent) + ":/usr/bin:/bin", "HOME": str(work / "home"),
            "TMPDIR": str(work / "tmp"), "LANG": "C.UTF-8", "CI": "true"}


def run_npm(node, cli, work, cwd, env, workspace):
    args = [str(node), str(cli), "install", "--package-lock-only=true", "--package-lock=true",
            "--lockfile-version=3", "--ignore-scripts=true", "--audit=false", "--fund=false",
            "--update-notifier=false", "--progress=false", "--loglevel=error",
            "--include=dev", "--include=optional", "--include=peer",
            "--registry=" + REGISTRY, "--replace-registry-host=never", "--strict-ssl=true",
            "--fetch-retries=1", "--fetch-timeout=20000", "--fetch-retry-mintimeout=1000",
            "--fetch-retry-maxtimeout=2000", "--userconfig=" + str(work / "user.npmrc"),
            "--globalconfig=" + str(work / "global.npmrc"), "--cache=" + str(work / "npm-cache"),
            "--workspaces=" + ("true" if workspace else "false")]
    if workspace:
        args.append("--include-workspace-root=true")
    proc = subprocess.run(args, cwd=cwd, env=env, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, check=False, timeout=90)
    require(proc.returncode == 0, "Public npm registry lock generation failed")


def generate_fixture(work, node, cli):
    env = npm_environment(work, node)
    for command, expected in (([str(node), "--version"], "v" + NODE),
                              ([str(node), str(cli), "--version"], NPM)):
        proc = subprocess.run(command, cwd=work, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True, check=False, timeout=15)
        require(proc.returncode == 0 and proc.stdout.strip() == expected, "Unexpected fixture Node/npm version")
    print("Registry fixture toolchain: Node", NODE, "npm", NPM, flush=True)
    target = work / "fixture"
    root_docs = {p: MANIFESTS[p] for p in ("package.json", MEMBER)}
    write_manifests(target, root_docs)
    run_npm(node, cli, work, target, env, workspace=True)
    check_tree(target, root_docs, {"package-lock.json"})
    # Generate independent locks outside the parent workspace, then assemble.
    # Never invoke npm on the assembled fixture or a real repository.
    for index, relative in enumerate((MEMBER, INDEPENDENT)):
        separate = work / f"generation-{index}"
        documents = {"package.json": MANIFESTS[relative]}
        write_manifests(separate, documents)
        run_npm(node, cli, work, separate, env, workspace=False)
        check_tree(separate, documents, {"package-lock.json"})
        dest = target / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(manifest_bytes(MANIFESTS[relative]))
        shutil.copyfile(separate / "package-lock.json", dest.with_name("package-lock.json"))
    dest = target / STANDALONE
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(manifest_bytes(MANIFESTS[STANDALONE]))
    paths = check_tree(target, MANIFESTS, EXPECTED)
    print("Public registry fixture lock generation completed (three roots, no installed packages)", flush=True)
    return target, paths


def verify_generated_metadata(target):
    for lock, pairs in EXPECTED.items():
        packages = json.loads((target / lock).read_text(encoding="utf-8"))["packages"]
        for name, version in pairs:
            entries = [e for p, e in packages.items()
                       if (p == "node_modules/" + name or p.endswith("/node_modules/" + name))
                       and e.get("version") == version]
            require(entries, "Missing generated fixture package metadata")
            if name in {"lodash", "typescript", "strip-ansi", "ansi-regex"}:
                require(all(e.get("dev") is True for e in entries), "Missing generated development metadata")
            if name == "is-number":
                require(all(e.get("optional") is True for e in entries), "Missing generated optional metadata")
            if name == "strip-ansi":
                require(all(e.get("dependencies") == {"ansi-regex": "^5.0.1"} for e in entries),
                        "Unexpected generated transitive declaration")


def run_fixture(work, node, cli, binary, inventory, verify_report, policy):
    target, paths = generate_fixture(work, node, cli)
    before = fixture_snapshot(target)
    require(set(paths) == before.keys(), "Registry fixture snapshot paths differ")
    try:
        actual, local = inventory(target, paths, npm_manager=MANAGER, standalone_manifests=[STANDALONE])
    except Exception:
        raise FixtureError("Generated registry fixture failed strict npm inventory") from None
    require(actual == EXPECTED and local == EXPECTED_LOCAL, "Generated registry fixture identity set changed")
    verify_generated_metadata(target)
    print("Registry fixture graph and exact per-lock identities verified (6/2/1)", flush=True)
    scanwork = work / "scanner"
    require(fixture_snapshot(target) == before, "Registry fixture changed before scanning")
    scanwork.mkdir(mode=0o700)
    try:
        report = policy["scanner"](binary, scanwork, target, "vuln")
        require(fixture_snapshot(target) == before, "Registry fixture changed during scanning")
        counts = verify_report(report, target, actual, local)
        evidence = policy["verify_multi_root_fixture"](report, target, EXPECTED)
    except Exception:
        raise FixtureError("Registry fixture scanner or per-lock report evidence failed") from None
    require(all(any(pair == ("lodash", version) and level in ("HIGH", "CRITICAL")
                    for pair, level in evidence[lock]) for lock, version in ADVISORIES.items()),
            "Registry fixture independent dev advisory evidence missing")
    reference_counts = dict.fromkeys(("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"), 0)
    for entries in evidence.values():
        for _, level in entries:
            reference_counts[level] += 1
    require(counts == reference_counts, "Strict npm report severity counts differ from fixture evidence")
    print("Registry fixture strict report identity and severity evidence verified", flush=True)
    print("Registry-generated npm multi-root fixture and real scanner evidence passed", flush=True)


def main():
    repo = Path(__file__).resolve().parents[1]
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    require(re.fullmatch(r"[0-9a-f]{40}", sha) and sha == os.environ.get("GITHUB_SHA"),
            "Registry fixture checkout does not match event SHA")
    policy = load_scanner_policy(repo)
    sys.path.insert(0, str(repo / "scripts"))
    from security_npm_report import strict_npm_report_inventory, verify_npm_report
    from security_npm_fixture_scan import run_fixture_scanner
    from security_npm_clean_fixture import MANAGER as CLEAN_MANAGER, CleanFixtureError, run_clean_fixture
    require(CLEAN_MANAGER == MANAGER, "Clean fixture npm manager pin changed")
    policy["scanner"] = run_fixture_scanner
    node = Path(shutil.which("node") or "/missing-node").resolve()
    cli = node.parent.parent / "lib/node_modules/npm/bin/npm-cli.js"
    binary = Path(os.environ["RUNNER_TEMP"]).resolve() / "governance-registry-trivy/trivy"
    require(node.is_file() and cli.is_file() and binary.is_file(), "Fixture toolchain unavailable")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="governance-registry-fixture-", dir=os.environ["RUNNER_TEMP"]) as tmp:
        run_fixture(Path(tmp).resolve(), node, cli, binary, strict_npm_report_inventory,
                    verify_npm_report, policy)
    with tempfile.TemporaryDirectory(prefix="governance-clean-fixture-", dir=os.environ["RUNNER_TEMP"]) as tmp:
        try:
            run_clean_fixture(Path(tmp).resolve(), binary, strict_npm_report_inventory,
                              verify_npm_report, policy, fixture_snapshot)
        except CleanFixtureError as exc:
            raise FixtureError(str(exc)) from None
    print("Registry fixture source SHA:", sha, flush=True)


if __name__ == "__main__":
    try:
        main()
    except FixtureError as exc:
        raise SystemExit(str(exc)) from None
    except Exception:
        raise SystemExit("Registry fixture failed: runtime or evidence unavailable") from None
