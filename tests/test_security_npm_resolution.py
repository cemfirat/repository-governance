import base64
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from security_npm_scope import ScopeError
from security_npm_resolution import compile_range, matches, stable_version, strict_npm_inventory

MANAGER = "npm@10.9.2"
EMPTY = "tools/empty/package.json"


def pkg(name, version="1.0.0", **fields):
    return dict(name=name, version=version, **fields)


def external(name, version, **fields):
    return dict(version=version, resolved=f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz",
                integrity="sha512-" + base64.b64encode(bytes(64)).decode(), **fields)


def lock(manifest, entries):
    return dict(name=manifest["name"], version=manifest["version"], lockfileVersion=3,
                packages=copy.deepcopy({"": manifest, **entries}))


class NpmResolutionTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        main = pkg("fixture", packageManager=MANAGER, workspaces=["apps/*"],
                   devDependencies={"parent": "^1.0.0", "lib": "1.x", "@fixture/app": "^1.0.0"},
                   optionalDependencies={"opt": "~3.1.0"})
        member = pkg("@fixture/app", dependencies={"lib": "^2.0.0"},
                     peerDependencies={"peer": "^5.0.0"}, peerDependenciesMeta={"peer": {"optional": True}})
        self.docs = {
            "package.json": main, "apps/client/package.json": member,
            EMPTY: pkg("empty"),
            "package-lock.json": lock(main, {
                "apps/client": member,
                "node_modules/@fixture/app": {"link": True, "resolved": "apps/client"},
                "node_modules/parent": external("parent", "1.1.0", dependencies={"leaf": ">=2 <3"},
                                                peerDependencies={"lib": "^1.0.0"}),
                "node_modules/parent/node_modules/leaf": external("leaf", "2.1.0", dependencies={"parent": "^1"}),
                "node_modules/lib": external("lib", "1.2.0"),
                "apps/client/node_modules/lib": external("lib", "2.0.0"),
                "node_modules/opt": external("opt", "3.1.4", optional=True),
            }),
            "apps/client/package-lock.json": lock(member, {"node_modules/lib": external("lib", "2.0.0")}),
        }

    def inventory(self, *, manager=MANAGER, standalone=(EMPTY,), extra_paths=()):
        for path, data in self.docs.items():
            dest = self.root / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(json.dumps(data))
        return strict_npm_inventory(self.root, list(self.docs) + list(extra_paths), npm_manager=manager,
                                    standalone_manifests=standalone)

    def reject(self, change, reason):
        original = copy.deepcopy(self.docs)
        try:
            change(self.docs)
            with self.assertRaisesRegex(ScopeError, reason):
                self.inventory()
        finally:
            self.docs = original

    def update_manifest(self, directory, **fields):
        prefix = directory + "/" if directory else ""
        self.docs[prefix + "package.json"].update(fields)
        if prefix + "package-lock.json" in self.docs:
            self.docs[prefix + "package-lock.json"]["packages"][""].update(fields)
        if directory == "apps/client":
            self.docs["package-lock.json"]["packages"][directory].update(fields)

    def test_graph_workspace_transitive_peer_cycle_optional_and_nested_lock(self):
        self.assertEqual(self.inventory(), {
            "package-lock.json": {("parent", "1.1.0"), ("leaf", "2.1.0"), ("lib", "1.2.0"),
                                  ("lib", "2.0.0"), ("opt", "3.1.4")},
            "apps/client/package-lock.json": {("lib", "2.0.0")},
        })

    def test_native_npm_generated_synthetic_registry_fixture(self):
        fixture = json.loads((Path(__file__).parent / "fixtures/npm-resolution-generated.json").read_text())
        self.assertEqual(fixture["provenance"]["npm"], "10.9.2")
        self.docs = fixture["documents"]
        prefix = "governance-synthetic-graph-"
        self.assertEqual(self.inventory(), {
            "package-lock.json": {(prefix + "lib", "1.2.0"), (prefix + "lib", "2.0.0"),
                                  (prefix + "parent", "1.1.0"), (prefix + "leaf", "2.1.0"),
                                  (prefix + "opt", "3.1.4")},
            "apps/client/package-lock.json": {(prefix + "lib", "2.0.0")},
        })
        # Same-name compatible outer package cannot replace the workspace version.
        self.reject(lambda d: d["package-lock.json"]["packages"].pop(
            "apps/client/node_modules/" + prefix + "lib"), "Locked version violates dependency constraint")

    def test_supported_stable_ranges(self):
        cases = [("1.2.3", "1.2.3", "1.2.4"), ("^1.2.3", "1.9.9", "2.0.0"),
                 ("^0.2.3", "0.2.9", "0.3.0"), ("^0.0.3", "0.0.3", "0.0.4"),
                 ("^0.0", "0.0.8", "0.1.0"), ("^0", "0.9.9", "1.0.0"),
                 ("~1.2", "1.2.9", "1.3.0"), ("~1", "1.9.0", "2.0.0"),
                 ("1.2.x", "1.2.9", "1.3.0"), ("1", "1.9.9", "2.0.0"),
                 (">=1.2 <2", "1.2.0", "2.0.0"), (">1.2", "1.3.0", "1.2.99"),
                 ("<=1.2", "1.2.99", "1.3.0"), ("1.2.3 - 2.0.0", "2.0.0", "2.0.1"),
                 ("^1 || ^3", "3.9.0", "2.0.0"), ("=1.2.3", "1.2.3", "1.2.4")]
        for spec, yes, no in cases:
            with self.subTest(spec=spec):
                self.assertTrue(matches(stable_version(yes), compile_range(spec)))
                self.assertFalse(matches(stable_version(no), compile_range(spec)))
        self.assertTrue(matches(stable_version("99.0.0"), compile_range("*")))

    def test_unsupported_version_and_range_syntax(self):
        for version in ("1.0.0-beta.1", "1.0.0+build", "01.0.0", "1.0", "1000000000.0.0"):
            with self.subTest(version=version), self.assertRaises(ScopeError):
                stable_version(version)
        for spec in ("latest", "workspace:*", "npm:lib@1", "file:../lib", "v1.0.0", "^1.0.0-rc..1",
                     "1.x.2", "1 ||", "|| 1", "1 | 2", "", " 1", ">=*", "1 - 2", "=>1", "1\t2"):
            with self.subTest(spec=spec), self.assertRaises(ScopeError):
                compile_range(spec)

    def test_manager_explicit_and_unambiguous(self):
        for manager in ("pnpm@10.9.2", "npm@latest", "npm@9.0.0", "npm@10.9.2+sha512.fake", "npm@11.0.0"):
            with self.subTest(manager=manager), self.assertRaises(ScopeError):
                self.inventory(manager=manager)
        self.reject(lambda d: d["package.json"].pop("packageManager"), "Explicit root npm manager required")
        for path in ("apps/client/package.json", EMPTY):
            self.reject(lambda d: d[path].update(packageManager="yarn@4.0.0"), "Conflicting package manager")
        self.reject(lambda d: d[EMPTY].update(devEngines={"packageManager": {"name": "pnpm"}}), "devEngines")
        self.reject(lambda d: d[EMPTY].update(engines={"npm": "^11"}), "violates engine constraint")
        self.reject(lambda d: d[EMPTY].update(engines={"pnpm": "*"}), "Unsupported engine policy")
        self.reject(lambda d: d["package-lock.json"]["packages"][""].update(packageManager="npm@11.0.0"),
                    "Conflicting package manager")
        for path in (".npmrc", "apps/client/.npmrc", ".yarn/releases/yarn.cjs", "tools/bunfig.toml"):
            with self.subTest(path=path), self.assertRaisesRegex(ScopeError, "manager configuration"):
                self.inventory(extra_paths=(path,))

    def test_volta_manifest_toolchain_policy_is_rejected(self):
        # Exercise an independent nested lock as well as a workspace member.
        independent = pkg("independent", dependencies={"lib": "1.0.0"})
        self.docs["tools/job/package.json"] = independent
        self.docs["tools/job/package-lock.json"] = lock(independent, {
            "node_modules/lib": external("lib", "1.0.0"),
        })
        self.assertIn("tools/job/package-lock.json", self.inventory())
        for path in ("package.json", "apps/client/package.json", "tools/job/package.json", EMPTY):
            for volta in ({"npm": "11.0.0"}, {"extends": "../package.json"},
                          {"npm": "10.9.2"}, {"yarn": "4.0.0"}, {}, None):
                with self.subTest(path=path, volta=volta):
                    # No changes to lock snapshots, dependencies or scope.
                    self.reject(lambda d: d[path].update(volta=volta), "Unsupported Volta toolchain policy")
        self.assertIn("tools/job/package-lock.json", self.inventory())

    def test_volta_lock_metadata_is_rejected(self):
        # The same rule applies to lock metadata and package declarations,
        # without following any path from a target-controlled field.
        locations = (("package-lock.json", None), ("apps/client/package-lock.json", None),
                     ("package-lock.json", ""), ("package-lock.json", "apps/client"),
                     ("apps/client/package-lock.json", ""), ("package-lock.json", "node_modules/lib"))
        expected = self.inventory()
        for lock_path, entry_path in locations:
            for volta in ({"npm": "11.0.0"}, {"extends": "../package.json"}, None):
                with self.subTest(lock=lock_path, entry=entry_path, volta=volta):
                    def change(d):
                        entry = d[lock_path] if entry_path is None else d[lock_path]["packages"][entry_path]
                        entry["volta"] = volta
                    self.reject(change, "Unsupported Volta toolchain policy")
        self.assertEqual(self.inventory(), expected)

    def test_standalone_is_exact_explicit_and_dependency_free(self):
        for policy in ((), (EMPTY, EMPTY), (EMPTY, "other/package.json"), (EMPTY, "apps/client/package.json"),
                       ("../package.json",), ("package.json",)):
            with self.subTest(policy=policy), self.assertRaises(ScopeError):
                self.inventory(standalone=policy)
        for group in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            with self.subTest(group=group):
                self.reject(lambda d: d[EMPTY].update({group: {"lib": "*"}}), "Unaccounted dependency-bearing")

    def test_direct_and_transitive_constraint_mismatch(self):
        def direct(d):
            d["package-lock.json"]["packages"]["node_modules/lib"] = external("lib", "9.0.0")
        def transitive(d):
            d["package-lock.json"]["packages"]["node_modules/parent/node_modules/leaf"] = external("leaf", "3.0.0")
        def nested(d):
            d["apps/client/package-lock.json"]["packages"]["node_modules/lib"] = external("lib", "1.0.0")
        for change in (direct, transitive, nested):
            self.reject(change, "Locked version violates dependency constraint")
        self.reject(lambda d: d["package-lock.json"]["packages"]["node_modules/parent"]["dependencies"].update(leaf="latest"),
                    "Unsupported npm range")
        self.reject(lambda d: d["package-lock.json"]["packages"]["node_modules/parent"]["dependencies"].update(leaf="^9"),
                    "Locked version violates dependency constraint")

    def test_missing_and_orphan_graph_packages(self):
        self.reject(lambda d: d["package-lock.json"]["packages"].pop("node_modules/parent/node_modules/leaf"),
                    "Unresolved npm graph dependency")
        for path in ("node_modules/unreachable", "node_modules/parent/node_modules/unreachable"):
            self.reject(lambda d: d["package-lock.json"]["packages"].update({path: external("unreachable", "1.0.0")}),
                        "Unreachable npm lock package")
        for path in ("node_modules/missing/node_modules/leaf", "node_modules/@fixture/app/node_modules/leaf"):
            self.reject(lambda d: d["package-lock.json"]["packages"].update({path: external("leaf", "1.0.0")}),
                        "Missing or linked install parent")

    def test_nearest_dependency_not_fallback_to_compatible_root(self):
        packages = self.docs["package-lock.json"]["packages"]
        packages["node_modules/parent"]["dependencies"]["lib"] = "^1"
        self.inventory()
        self.reject(lambda d: d["package-lock.json"]["packages"].update({
            "node_modules/parent/node_modules/lib": external("lib", "9.0.0")}),
                    "Locked version violates dependency constraint|Nested external peer is ambiguous")
        # Peer-free nearest lookup also must not use a compatible outer version.
        packages = self.docs["package-lock.json"]["packages"]
        packages["node_modules/parent"].pop("peerDependencies")
        self.reject(lambda d: d["package-lock.json"]["packages"].update({
            "node_modules/parent/node_modules/lib": external("lib", "9.0.0")}),
                    "Locked version violates dependency constraint")

    def test_optional_peer_absence_does_not_allow_bad_present_version_or_spec(self):
        self.inventory()
        self.reject(lambda d: d["package-lock.json"]["packages"].update({"node_modules/peer": external("peer", "4.0.0")}),
                    "Locked version violates dependency constraint")
        self.update_manifest("apps/client", peerDependencies={"peer": "latest"})
        with self.assertRaisesRegex(ScopeError, "Unsupported npm range"):
            self.inventory()

    def test_lock_version_and_legacy_map(self):
        self.reject(lambda d: d["package-lock.json"].update(lockfileVersion=3.0), "Unsupported exact npm lock version")
        self.reject(lambda d: d["package-lock.json"].update(dependencies={}), "Unexpected legacy lock dependency map")

    def test_workspace_link_constraint_and_overlapping_ancestry(self):
        self.update_manifest("", devDependencies={"parent": "^1", "lib": "1.x", "@fixture/app": "^2"})
        with self.assertRaisesRegex(ScopeError, "Locked version violates dependency constraint"):
            self.inventory()
        self.update_manifest("", devDependencies={"parent": "^1", "lib": "1.x", "@fixture/app": "^1"},
                             workspaces=["apps/client", "apps/client/child"])
        child = pkg("@fixture/child")
        self.docs["apps/client/child/package.json"] = child
        self.docs["package-lock.json"]["packages"].update({"apps/client/child": child,
            "node_modules/@fixture/child": {"link": True, "resolved": "apps/client/child"}})
        with self.assertRaisesRegex(ScopeError, "Overlapping workspace ancestry"):
            self.inventory()


if __name__ == "__main__":
    unittest.main()
