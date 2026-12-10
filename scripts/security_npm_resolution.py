"""Dormant strict npm-v3 graph policy, layered over security_npm_scope.

Only trusted code and an immutable regular tracked-blob staging tree. This
restricted stable-version resolver is not npm Arborist or a package authenticity
check. Unsupported declarations fail closed; no target config/code is loaded.
"""

from pathlib import PurePosixPath
import re

from security_npm_scope import (
    GROUPS, clean_path, declaration, installed_name, join, npm_inventory,
    require, strict_json, workspace_members,
)

NUMBER = r"(?:0|[1-9][0-9]{0,8})"
STABLE = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}\Z")
TOKEN = re.compile(rf"(\^|~|>=|<=|>|<|=)?({NUMBER}|[xX*])(?:\.({NUMBER}|[xX*]))?(?:\.({NUMBER}|[xX*]))?\Z")
MANAGER = re.compile(rf"npm@(?:10|11)\.{NUMBER}\.{NUMBER}\Z")
CONFIG = {".npmrc", ".yarnrc", ".yarnrc.yml", ".pnpmfile.cjs", "pnpmfile.cjs",
          "pnpm-workspace.yml", "bunfig.toml", ".pnp.cjs", ".pnp.js", ".pnp.loader.mjs"}
MAX_EDGES = 100000


def stable_version(value):
    require(isinstance(value, str) and STABLE.fullmatch(value), "Unsupported stable npm version")
    return tuple(map(int, value.split(".")))


def increment(version, index):
    return version[:index] + (version[index] + 1,) + (0,) * (2 - index)


def parse_token(token):
    match = TOKEN.fullmatch(token)
    require(match is not None, "Unsupported npm range token")
    op, *parts = match.groups()
    known = []
    missing = False
    for part in parts:
        if part is None or part in ("x", "X", "*"):
            missing = True
        else:
            require(not missing, "Ambiguous npm wildcard")
            known.append(int(part))
    size = len(known)
    low = tuple(known) + (0,) * (3 - size)
    if size == 0:
        require(op in (None, "=", "^", "~"), "Unsupported npm wildcard comparator")
        return []
    upper = increment(low, size - 1) if size < 3 else None
    if op == "^":
        index = next((i for i, n in enumerate(known) if n), size - 1)
        return [("ge", low), ("lt", increment(low, index))]
    if op == "~":
        return [("ge", low), ("lt", increment(low, min(1, size - 1)))]
    if op in (None, "="):
        return [("ge", low), ("lt", upper)] if upper else [("eq", low)]
    if op == ">=":
        return [("ge", low)]
    if op == "<":
        return [("lt", low)]
    if op == ">":
        return [("ge", upper)] if upper else [("gt", low)]
    return [("lt", upper)] if upper else [("le", low)]


def compile_range(spec):
    """Stable exact, partial, wildcard, caret, tilde, comparator/OR, full hyphen.

    Deliberately excludes tags, aliases, prerelease/build, loose syntax, empty
    alternatives and ambiguous wildcards. Stable versions only in comparisons.
    """
    require(isinstance(spec, str) and 0 < len(spec) <= 256 and spec == spec.strip()
            and re.fullmatch(r"[0-9xX*.^~<>=| -]+", spec), "Unsupported npm range")
    branches = spec.split("||")
    require(len(branches) <= 8, "Too many npm range alternatives")
    result = []
    for branch in branches:
        branch = branch.strip(" ")
        require(bool(branch), "Empty npm range alternative")
        if " - " in branch:
            parts = branch.split(" - ")
            require(len(parts) == 2, "Unsupported npm hyphen range")
            lo, hi = map(stable_version, parts)
            result.append([("ge", lo), ("le", hi)])
        else:
            tokens = branch.split()
            require(0 < len(tokens) <= 16, "Too many npm range comparators")
            result.append([bound for token in tokens for bound in parse_token(token)])
    return result


def matches(version, ranges):
    return any(all({"eq": version == bound, "ge": version >= bound, "gt": version > bound,
                    "le": version <= bound, "lt": version < bound}[op]
                   for op, bound in branch) for branch in ranges)


def check_manager(data, manager, *, root=False):
    require(not root or data.get("packageManager") == manager, "Explicit root npm manager required")
    require("packageManager" not in data or data["packageManager"] == manager,
            "Conflicting package manager declaration")
    require("devEngines" not in data, "Unsupported devEngines policy")
    # Do not resolve project-level toolchain pins or their extends references.
    # Any Volta declaration is outside this deliberately narrow npm policy.
    require("volta" not in data, "Unsupported Volta toolchain policy")
    engines = data.get("engines", {})
    require(isinstance(engines, dict) and set(engines) <= {"node", "npm"}
            and all(isinstance(v, str) and v for v in engines.values()), "Unsupported engine policy")
    if "npm" in engines:
        require(matches(stable_version(manager[4:]), compile_range(engines["npm"])),
                "Npm manager violates engine constraint")


def graph(packages, local, manager):
    # The preceding scope pass validates snapshots, links and artifact origin.
    # Revalidate stable identities, all edges, parents and reachability per lock.
    links, versions, parents, declarations = {}, {}, {}, {}
    for path, entry in packages.items():
        require(len(path) <= 1024 and len(path.split("/")) <= 64, "Npm install path too deep")
        if path in local:
            name = entry["name"]
        else:
            name = installed_name(path, local - {""})
            require("node_modules" not in name.split("/"), "Ambiguous npm install name")
            parts = path.split("/")
            last = max(i for i, part in enumerate(parts) if part == "node_modules")
            parent = "/".join(parts[:last])
            parents[path] = parent
            if entry.get("link") is True:
                links[path] = entry["resolved"]
                continue
        check_manager(entry, manager)
        versions[path] = stable_version(entry["version"])
        require(all(isinstance(entry.get(k, {}), dict) and len(entry.get(k, {})) <= 256
                    for k in GROUPS), "Unsupported dependency group size")
        data = declaration(dict(entry, name=name))
        if path not in local:
            require(not data[2]["devDependencies"] and not data[4], "Unsupported external declaration")
        declarations[path] = data
    for path, parent in parents.items():
        require(parent in versions, "Missing or linked install parent")
    for path, member in links.items():
        require(member in local and member != "", "Unknown workspace link target")
        versions[path] = versions[member]

    def resolve(owner, name, peer):
        # External peers resolve beside or above their owner, not inside it.
        if peer and owner not in local:
            require(join(owner, "node_modules/" + name) not in versions, "Nested external peer is ambiguous")
        current = parents[owner] if peer and owner not in local else owner
        while True:
            candidate = join(current, "node_modules/" + name)
            if candidate in versions:
                return candidate
            if current == "":
                return None
            current = "" if current in local else parents[current]

    edges = {path: set() for path in versions}
    for path, member in links.items():
        edges[path].add(member)
    count = 0
    for path, (_, _, groups, meta, _) in declarations.items():
        for group, dependencies in groups.items():
            for name, spec in dependencies.items():
                count += 1
                require(count <= MAX_EDGES, "Npm dependency graph too large")
                # Even absent optional peers must have supported range syntax.
                ranges = compile_range(spec)
                peer = group == "peerDependencies"
                resolved = resolve(path, name, peer)
                if peer and meta.get(name, {}).get("optional") is True and resolved is None:
                    continue
                require(resolved is not None, "Unresolved npm graph dependency")
                require(matches(versions[resolved], ranges), "Locked version violates dependency constraint")
                edges[path].add(resolved)
    # Workspace links are installed implicitly by npm, even if not declared
    # as dependencies of the root. All external packages must be reachable.
    seen = set()
    pending = list(local | links.keys())
    while pending:
        current = pending.pop()
        if current not in seen:
            seen.add(current)
            pending.extend(edges[current] - seen)
    require(seen == versions.keys(), "Unreachable npm lock package")


def strict_npm_inventory(root, paths, *, npm_manager, standalone_manifests):
    """Return existing per-lock identities only after strict graph validation.

    npm_manager and standalone_manifests are trusted explicit scope inputs,
    not target-derived defaults. Caller must hold an immutable staged tree
    across both reads. No production scanner wiring or profile is enabled.
    """
    require(isinstance(npm_manager, str) and MANAGER.fullmatch(npm_manager), "Unsupported npm manager pin")
    require(isinstance(standalone_manifests, (list, tuple)) and len(standalone_manifests) <= 256
            and all(clean_path(p) and p.endswith("/package.json") for p in standalone_manifests)
            and len(set(standalone_manifests)) == len(standalone_manifests), "Invalid standalone manifest policy")
    require(not any(PurePosixPath(p).name in CONFIG or ".yarn" in PurePosixPath(p).parts
                    for p in paths), "Unsupported package manager configuration")
    inventory = npm_inventory(root, paths)
    manifests = {p.removesuffix("/package.json") if p != "package.json" else "": strict_json(root, p)
                 for p in paths if PurePosixPath(p).name == "package.json"}
    members = workspace_members(manifests[""].get("workspaces", []), set(manifests) - {""})
    require(not any(a != b and a.startswith(b + "/") for a in members for b in members),
            "Overlapping workspace ancestry unsupported")
    locks = {p.removesuffix("/package-lock.json") if p != "package-lock.json" else "": strict_json(root, p)
             for p in inventory}
    require(set(standalone_manifests) == {join(d, "package.json") for d in manifests.keys() - members - locks.keys()},
            "Standalone manifest policy does not match scope")
    for directory, data in manifests.items():
        check_manager(data, npm_manager, root=directory == "")
        stable_version(data["version"])
    for directory, lock in locks.items():
        require(type(lock["lockfileVersion"]) is int and lock["lockfileVersion"] == 3,
                "Unsupported exact npm lock version")
        require("dependencies" not in lock, "Unexpected legacy lock dependency map")
        check_manager(lock, npm_manager)
        graph(lock["packages"], {""} | (members if directory == "" else set()), npm_manager)
    return inventory
