"""Exact per-lock evidence for the dormant npm multi-root profile.

Trusted governance code only. The caller must stage the full regular tracked
blob tree immutably, obtain the inventory before scanning, and supply the
fresh report from the checksum-pinned scanner invoked on that same tree.
Report consistency does not authenticate registry metadata, prove absence of
advisories, or replace scanner/process/database provenance checks.
"""

from pathlib import Path

from security_npm_resolution import strict_npm_inventory
from security_npm_scope import clean_path, identity, require, strict_json
from security_npm_semver import version_key

ROOT_LOCK = "package-lock.json"
MAX_PACKAGES = 20000
MAX_ADVISORIES = 200000
LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def check_root(root):
    require(isinstance(root, Path) and root.is_absolute() and root == root.resolve()
            and root.is_dir(), "Invalid npm scan root")


def raw_pair(name, version):
    require(isinstance(name, str) and 0 < len(name) <= 1024, "Invalid npm report package name")
    version_key(version)
    # Precedence validation is not normalization: preserve the entire version.
    return identity(name, version)


def check_inventories(external, local):
    require(isinstance(external, dict) and isinstance(local, dict)
            and ROOT_LOCK in external and 1 <= len(external) <= 16
            and external.keys() == local.keys(), "Invalid npm report inventories")
    for lock, pairs in external.items():
        require(clean_path(lock) and Path(lock).name == ROOT_LOCK,
                "Invalid npm report lock path")
        members = local[lock]
        require(isinstance(pairs, (set, frozenset)) and bool(pairs)
                and isinstance(members, (set, frozenset))
                and len(pairs) + len(members) <= MAX_PACKAGES
                and (lock == ROOT_LOCK or not members), "Invalid npm report lock inventory")
        for pair in pairs | members:
            require(isinstance(pair, tuple) and len(pair) == 2, "Invalid npm report identity")
            raw_pair(*pair)
        # Trivy merges repeated package identities within a lock. A registry
        # package and a local link with the same identity cannot be distinguished.
        require(not pairs & members, "Ambiguous local and registry npm identity")


def strict_npm_report_inventory(root, paths, *, npm_manager, standalone_manifests):
    """Return external and optional local workspace identities per lock.

    Never derive allowed identities from scanner output. The additional read
    below is safe only while the caller holds the immutable staged tree.
    Existing scope/graph validation accounts for every local link and snapshot.
    Root and independent subproject manifests are not installed local packages.
    """
    check_root(root)
    external = strict_npm_inventory(root, paths, npm_manager=npm_manager,
                                    standalone_manifests=standalone_manifests)
    packages = strict_json(root, ROOT_LOCK)["packages"]
    local = {lock: set() for lock in external}
    for entry in packages.values():
        if entry.get("link") is True:
            member = packages[entry["resolved"]]
            local[ROOT_LOCK].add(raw_pair(member["name"], member["version"]))
    check_inventories(external, local)
    return external, local


def verify_npm_report(report, root, external, local):
    """Validate complete raw name/version evidence and return severity counts.

    Exactly one npm language-package result per expected lock. Optional local
    link evidence is restricted to that lock and cannot replace external pairs.
    Every reported advisory (including for local links) counts; unfamiliar or
    missing severity counts as UNKNOWN, which the existing gate must block.
    An omitted Vulnerabilities list is Trivy's empty-list representation.
    """
    check_root(root)
    check_inventories(external, local)
    aliases = {}
    for lock in external:
        for alias in (lock, "./" + lock, str(root / lock)):
            require(alias not in aliases, "Ambiguous npm report target")
            aliases[alias] = lock
    require(isinstance(report, dict) and type(report.get("SchemaVersion")) is int
            and report["SchemaVersion"] == 2 and report.get("ArtifactType") == "filesystem"
            and report.get("ArtifactName") == str(root) and isinstance(report.get("Results"), list),
            "Invalid npm scanner report or artifact")
    require(len(report["Results"]) == len(external), "Missing or foreign npm lock result")
    counts = dict.fromkeys(LEVELS, 0)
    seen = set()
    for row in report["Results"]:
        require(isinstance(row, dict) and isinstance(row.get("Target"), str)
                and row["Target"] in aliases and row.get("Class") == "lang-pkgs"
                and row.get("Type") == "npm", "Unexpected npm scanner result")
        lock = aliases[row["Target"]]
        require(lock not in seen, "Duplicate npm lock result")
        seen.add(lock)
        packages = row.get("Packages")
        require(isinstance(packages, list) and 0 < len(packages) <= MAX_PACKAGES,
                "Missing or oversized npm package inventory")
        actual = set()
        for package in packages:
            require(isinstance(package, dict), "Invalid npm scanner package")
            pair = raw_pair(package.get("Name"), package.get("Version"))
            require(pair not in actual, "Duplicate npm scanner package identity")
            actual.add(pair)
        require(external[lock] <= actual, "Missing exact npm package/version evidence")
        require(actual <= external[lock] | local[lock], "Foreign npm package/version evidence")
        advisories = row.get("Vulnerabilities", [])
        require(isinstance(advisories, list) and len(advisories) <= MAX_ADVISORIES,
                "Invalid or oversized npm advisory inventory")
        for advisory in advisories:
            require(isinstance(advisory, dict), "Invalid npm advisory entry")
            advisory_id = advisory.get("VulnerabilityID")
            require(isinstance(advisory_id, str) and 0 < len(advisory_id) <= 256
                    and advisory_id.isascii() and all(33 <= ord(c) <= 126 for c in advisory_id),
                    "Invalid npm advisory identity")
            pair = raw_pair(advisory.get("PkgName"), advisory.get("InstalledVersion"))
            require(pair in actual, "Npm advisory lacks matching lock package evidence")
            level = advisory.get("Severity")
            counts[level if isinstance(level, str) and level in counts else "UNKNOWN"] += 1
    require(seen == external.keys(), "Missing npm lock result")
    return counts
