"""Fixed central-only clean npm metadata fixture at the lock-root count cap.

Synthetic names and placeholder integrity strings are test metadata only.
No npm/target execution, package downloads or package-authenticity claims.
The caller supplies the existing reviewed scanner, graph and report verifiers,
private work directory and snapshot function. Not a production scan profile.
"""

import json
from pathlib import Path

LOCK_ROOTS = 16
PACKAGES_PER_ROOT = 32
MANAGER = "npm@10.9.2"
MEMBER = "apps/client"
STANDALONE = "tools/empty/package.json"
NAMES = tuple(f"governance-fixture-no-registry-20261209-{i:02d}"
              for i in range(PACKAGES_PER_ROOT))
VERSIONS = {"": "1.0.0", MEMBER: "2.0.0",
            **{f"tools/independent-{i:02d}": f"{i % 3 + 1}.0.0"
               for i in range(LOCK_ROOTS - 2)}}
LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


class CleanFixtureError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise CleanFixtureError(message)


def relative(directory, filename):
    return f"{directory}/{filename}" if directory else filename


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def package_entry(name, version):
    return {"version": version, "dev": True,
            "resolved": f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz",
            "integrity": "sha512-" + "A" * 86 + "=="}


def generate_clean_fixture(root):
    """Generate fixed metadata and independent expected raw identity sets."""
    root.mkdir(mode=0o700)
    documents = {}
    for directory, version in VERSIONS.items():
        name = ("fixture-root" if not directory else "@fixture/client" if directory == MEMBER
                else "fixture-" + Path(directory).name)
        manifest = {"name": name, "version": "1.0.0", "private": True,
                    "devDependencies": dict.fromkeys(NAMES, version)}
        if not directory:
            manifest.update(packageManager=MANAGER, workspaces=["apps/*"])
        documents[relative(directory, "package.json")] = manifest
    documents[STANDALONE] = {"name": "fixture-empty", "version": "1.0.0", "private": True}
    for path, data in documents.items():
        write_json(root / path, data)

    expected = {relative(directory, "package-lock.json"): {(name, version) for name in NAMES}
                for directory, version in VERSIONS.items()}
    expected["package-lock.json"].update((name, VERSIONS[MEMBER]) for name in NAMES)
    local = {lock: set() for lock in expected}
    local["package-lock.json"].add(("@fixture/client", "1.0.0"))
    for directory, version in VERSIONS.items():
        manifest = documents[relative(directory, "package.json")]
        entries = {"": manifest, **{"node_modules/" + name: package_entry(name, version)
                                     for name in NAMES}}
        if not directory:
            entries[MEMBER] = documents[MEMBER + "/package.json"]
            entries["node_modules/@fixture/client"] = {"link": True, "resolved": MEMBER}
            entries.update({MEMBER + "/node_modules/" + name: package_entry(name, VERSIONS[MEMBER])
                            for name in NAMES})
        write_json(root / relative(directory, "package-lock.json"),
                   {"name": manifest["name"], "version": manifest["version"],
                    "lockfileVersion": 3, "requires": True, "packages": entries})
    return documents, expected, local


def run_clean_fixture(work, binary, inventory, verify_report, policy, snapshot):
    """Require both existing verifiers and zero advisory occurrences in every lock."""
    target = work / "fixture"
    try:
        documents, expected, local = generate_clean_fixture(target)
        paths = sorted(set(documents) | set(expected))
        before = snapshot(target, documents, expected)
        require(set(before) == set(paths) and len(expected) == LOCK_ROOTS
                and sum(map(len, expected.values())) == 544,
                "Clean fixture scope mismatch")
        external, members = inventory(target, paths, npm_manager=MANAGER,
                                      standalone_manifests=[STANDALONE])
        require(external == expected and members == local, "Clean fixture inventory mismatch")
        require(snapshot(target, documents, expected) == before, "Clean fixture changed before scanning")
        print("Bounded clean fixture graph verified (16 lock roots, 544 external identities)", flush=True)
        scanwork = work / "scanner"
        scanwork.mkdir(mode=0o700)
        report = policy["scanner"](binary, scanwork, target, "vuln")
        require(snapshot(target, documents, expected) == before, "Clean fixture changed during scanning")
        counts = verify_report(report, target, external, members)
        evidence = policy["verify_multi_root_fixture"](report, target, expected)
        require(counts == dict.fromkeys(LEVELS, 0) and evidence == {lock: [] for lock in expected},
                "Clean fixture advisory or reference evidence mismatch")
    except CleanFixtureError:
        raise
    except Exception:
        raise CleanFixtureError("Bounded clean fixture runtime or evidence unavailable") from None
    print("Bounded clean fixture strict and independent zero-advisory evidence verified", flush=True)
