"""Conservative, offline npm multi-root scope and report-evidence policy.

Only for trusted governance code, over a regular tracked-blob staging tree.
No npm execution, project code import, network, or scanner configuration loading.
This module is not yet a live security-baseline profile.
"""

import base64
import json
from pathlib import PurePosixPath
import re


class ScopeError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ScopeError(message)


SEGMENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")
NAME = re.compile(r"(?:@[A-Za-z0-9_][A-Za-z0-9_.-]*/)?[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\Z")
GROUPS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
UNSUPPORTED = {"pnpm-lock.yaml", "pnpm-workspace.yaml", "yarn.lock", "bun.lock", "bun.lockb",
               "npm-shrinkwrap.json", "composer.json", "composer.lock", "go.mod", "go.sum",
               "pyproject.toml", "Pipfile", "Pipfile.lock", "poetry.lock", "uv.lock", "setup.py",
               "setup.cfg", "Cargo.toml", "Cargo.lock", "Gemfile", "Gemfile.lock", "pom.xml",
               "build.gradle", "build.gradle.kts", "gradle.lockfile", "packages.config",
               "packages.lock.json", "Package.swift", "Package.resolved", "mix.exs", "mix.lock",
               "pubspec.yaml", "pubspec.lock", "deno.json", "deno.jsonc", "deno.lock"}


def join(root, suffix):
    return f"{root}/{suffix}" if root else suffix


def clean_path(path):
    return (isinstance(path, str) and path and len(path) <= 1024
            and all(SEGMENT.fullmatch(part) and part != "node_modules"
                    for part in path.split("/")))


def strict_json(root, path):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "Duplicate JSON member")
            result[key] = value
        return result

    def constant(_):
        raise ScopeError("Non-JSON constant")

    try:
        with (root / path).open("rb") as handle:
            raw = handle.read(16 * 1024 * 1024 + 1)
        require(0 < len(raw) <= 16 * 1024 * 1024, "Manifest/lockfile size unsupported")
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ScopeError("Unreadable or malformed manifest/lockfile") from exc
    require(isinstance(value, dict), "Manifest/lockfile must be an object")
    return value


def identity(name, version):
    require(isinstance(name, str) and NAME.fullmatch(name), "Unsupported npm name")
    require(isinstance(version, str) and VERSION.fullmatch(version), "Unsupported npm version")
    return name, version


def declaration(value):
    require(isinstance(value, dict), "Invalid package declaration")
    name, version = identity(value.get("name"), value.get("version"))
    groups = {}
    for key in GROUPS:
        group = value.get(key, {})
        require(isinstance(group, dict), "Invalid dependency group")
        for dep, spec in group.items():
            require(NAME.fullmatch(dep) and isinstance(spec, str) and 0 < len(spec) <= 256,
                    "Invalid dependency declaration")
            require(spec == spec.strip() and not re.search(r"[\x00-\x1f\x7f]", spec)
                    and re.fullmatch(r"[A-Za-z0-9.*xX^~<>=|+ -]+", spec)
                    and not spec.lower().startswith("git"),
                    "Unsupported non-registry dependency specification")
        groups[key] = group
    meta = value.get("peerDependenciesMeta", {})
    require(isinstance(meta, dict) and set(meta) <= set(groups["peerDependencies"])
            and all(isinstance(item, dict) and set(item) <= {"optional"}
                    and type(item.get("optional", False)) is bool for item in meta.values()),
            "Invalid peer dependency metadata")
    require(not any(value.get(key) for key in ("bundleDependencies", "bundledDependencies", "overrides")),
            "Unsupported bundle or override configuration")
    workspaces = value.get("workspaces", [])
    require(isinstance(workspaces, list) and all(isinstance(p, str) for p in workspaces),
            "Unsupported workspace declaration")
    return name, version, groups, meta, workspaces


def workspace_members(patterns, directories):
    members = set()
    require(len(patterns) <= 32 and len(set(patterns)) == len(patterns), "Ambiguous workspace patterns")
    for pattern in patterns:
        if pattern.endswith("/*"):
            parent = pattern[:-2]
            require(clean_path(parent), "Unsupported workspace pattern")
            matched = {d for d in directories if d.startswith(parent + "/")
                       and "/" not in d[len(parent) + 1:]}
        else:
            require(clean_path(pattern), "Unsupported workspace pattern")
            matched = {pattern} & directories
        require(matched and not members & matched, "Unmatched or overlapping workspace pattern")
        members.update(matched)
    return members


def installed_name(path, members):
    parts = path.split("/")
    require("node_modules" in parts, "Unexpected local lock entry")
    first = parts.index("node_modules")
    require(first == 0 or "/".join(parts[:first]) in members, "Unaccounted install location")
    i = first
    while i < len(parts):
        require(parts[i] == "node_modules" and i + 1 < len(parts), "Invalid npm install path")
        i += 1
        name = parts[i]
        i += 1
        if name.startswith("@"):
            require(i < len(parts), "Incomplete scoped npm name")
            name += "/" + parts[i]
            i += 1
        require(NAME.fullmatch(name), "Invalid npm install name")
    return name


def registry_origin(entry, name, version):
    resolved, integrity = entry.get("resolved"), entry.get("integrity")
    # Compare the raw URL, not a parser-normalized representation. Empty
    # query/fragment delimiters and stripped control characters are not canonical.
    canonical = f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
    require(isinstance(resolved, str) and len(resolved) <= 2048 and resolved == canonical,
            "Unsupported or mismatched package origin")
    require(isinstance(integrity, str) and integrity.startswith("sha512-"), "Missing SHA-512 integrity")
    try:
        digest = base64.b64decode(integrity[7:], validate=True)
    except (ValueError, TypeError) as exc:
        raise ScopeError("Invalid package integrity") from exc
    require(len(digest) == 64 and base64.b64encode(digest).decode() == integrity[7:],
            "Invalid package integrity")


def npm_inventory(root, paths):
    """Return {relative lockfile: {(name, version), ...}}; reject unknown scope.

    Caller must supply the complete regular tracked-blob inventory. Initial scope:
    npm v3, root workspaces (explicit directories or one trailing /*), independent
    nested lock roots, registry tarballs, and explicitly dependency-free manifests.
    Validates declaration snapshots, not npm's entire dependency resolver.
    """
    require(len(paths) == len(set(paths)), "Duplicate tracked paths")
    names = {PurePosixPath(p).name for p in paths}
    require(not any(n in UNSUPPORTED or n.startswith("requirements") and n.endswith(".txt")
                    or n.endswith((".csproj", ".fsproj", ".sbt")) for n in names),
            "Unsupported dependency ecosystem")
    selected = [p for p in paths if PurePosixPath(p).name in {"package.json", "package-lock.json"}]
    require(len(selected) <= 272 and all(clean_path(p) for p in selected),
            "Unsupported npm manifest path or inventory size")
    manifests = {p.removesuffix("/package.json") if p != "package.json" else "": strict_json(root, p)
                 for p in selected if PurePosixPath(p).name == "package.json"}
    locks = {p.removesuffix("/package-lock.json") if p != "package-lock.json" else "": strict_json(root, p)
             for p in selected if PurePosixPath(p).name == "package-lock.json"}
    require("" in locks and "" in manifests and set(locks) <= set(manifests)
            and len(locks) <= 16 and len(manifests) <= 256, "Missing root pair or unsupported inventory size")
    decl = {d: declaration(m) for d, m in manifests.items()}
    members = workspace_members(decl[""][4], set(manifests) - {""})
    require(len({decl[d][0] for d in members}) == len(members), "Duplicate workspace names")
    for directory, data in decl.items():
        if directory:
            require(not data[4], "Nested workspace declaration unsupported")
        if directory not in locks and directory not in members:
            require(not any(data[2].values()) and not data[3] and not data[4],
                    "Unaccounted dependency-bearing manifest")
    inventories = {}
    for directory, lock in sorted(locks.items()):
        packages = lock.get("packages")
        require(lock.get("lockfileVersion") == 3 and isinstance(packages, dict)
                and 0 < len(packages) <= 20000, "Unsupported npm lockfile")
        require(declaration(packages.get("")) == decl[directory]
                and identity(lock.get("name"), lock.get("version")) == decl[directory][:2],
                "Root declaration does not match lock snapshot")
        local = members if directory == "" else set()
        for member in local:
            require(declaration(packages.get(member)) == decl[member], "Workspace lock snapshot mismatch")
        expected, linked = set(), set()
        for path, entry in packages.items():
            require(isinstance(entry, dict), "Invalid npm lock entry")
            if path == "" or path in local:
                require("link" not in entry or entry["link"] is False,
                        "Invalid local declaration link flag")
                require(not {"resolved", "integrity", "inBundle"} & entry.keys(),
                        "External package metadata in local declaration")
                continue
            name = installed_name(path, local)
            if entry.get("link") is True:
                # The supported npm-v3 workspace link is a pure reference, not
                # a second package declaration or registry artifact descriptor.
                require(set(entry) == {"link", "resolved"}, "Unsupported workspace link fields")
                member = entry.get("resolved")
                require(isinstance(member, str) and member in local and member not in linked
                        and path == "node_modules/" + decl[member][0], "Unresolved or ambiguous workspace link")
                linked.add(member)
            else:
                require("link" not in entry or entry["link"] is False, "Invalid link flag")
                require(not entry.get("inBundle"), "Bundled package unsupported")
                pair = identity(entry.get("name", name), entry.get("version"))
                require(pair[0] == name, "Aliased package unsupported")
                registry_origin(entry, *pair)
                expected.add(pair)
        require(linked == local and expected, "Incomplete workspace links or empty locked inventory")
        # Check that every declared direct dependency has an accounted lock entry.
        # Full npm semver/resolver equivalence is a later independent gate.
        for member in {""} | local:
            data = decl[member if member else directory]
            for group, dependencies in data[2].items():
                for name in dependencies:
                    optional_peer = (group == "peerDependencies"
                                     and data[3].get(name) == {"optional": True})
                    require(optional_peer or join(member, "node_modules/" + name) in packages
                            or "node_modules/" + name in packages,
                            "Declared dependency missing from lock inventory")
        inventories[join(directory, "package-lock.json")] = expected
    return inventories


def verify_npm_report(report, root, inventories):
    """Bind expected name/version evidence to the exact relative lock root."""
    require(isinstance(report, dict) and type(report.get("SchemaVersion")) is int
            and isinstance(report.get("ArtifactName"), str) and isinstance(report.get("Results"), list),
            "Invalid npm scanner report")
    require(bool(inventories), "Empty expected npm inventory")
    require(all(isinstance(row, dict) and isinstance(row.get("Target"), str)
                for row in report["Results"]), "Invalid scanner result row")
    for lock, expected in inventories.items():
        require(clean_path(lock) and bool(expected), "Invalid expected lock inventory")
        allowed = {lock, "./" + lock, str(root / lock)}
        rows = [r for r in report["Results"] if isinstance(r, dict) and r.get("Target") in allowed]
        require(rows and all(isinstance(r.get("Packages"), list) for r in rows),
                "Missing lock-root scanner evidence")
        actual = set()
        for row in rows:
            for package in row["Packages"]:
                require(isinstance(package, dict), "Invalid scanner package entry")
                actual.add(identity(package.get("Name"), package.get("Version")))
        require(expected <= actual, "Missing exact name/version evidence for lock root")
