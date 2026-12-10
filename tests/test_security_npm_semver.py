import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from security_npm_scope import ScopeError
from security_npm_semver import compile_range, matches, stable_version, version_key


class NpmSemverTest(unittest.TestCase):
    def test_precedence_and_exact_build_identity_boundary(self):
        versions = ("1.0.0-0", "1.0.0-3", "1.0.0-10", "1.0.0-alpha", "1.0.0-alpha.1",
                    "1.0.0-alpha.beta", "1.0.0-beta.2", "1.0.0-beta.10", "1.0.0-rc.24", "1.0.0")
        self.assertEqual(sorted(map(version_key, reversed(versions))), list(map(version_key, versions)))
        self.assertEqual(version_key("1.0.0+build.01"), version_key("1.0.0+other"))
        self.assertEqual(version_key("1.0.0-rc.24+one"), version_key("1.0.0-rc.24+two"))
        self.assertNotEqual(version_key("1.0.0-rc.24"), version_key("1.0.0"))

    def test_prerelease_admission_per_comparator_set_and_core(self):
        cases = (
            ("*", "1.0.0-rc.24", False),
            ("^1.0.0", "1.1.0-beta.1", False),
            ("^1.0.0-beta.2", "1.0.0-beta.10", True),
            ("^1.0.0-beta.2", "1.0.0-beta.1", False),
            ("^1.0.0-beta.2", "1.0.0", True),
            ("^1.0.0-beta.2", "1.1.0-beta.1", False),
            ("^1.0.0-beta.2", "1.1.0", True),
            ("^1.0.0-beta.2", "2.0.0-0", False),
            ("^0.0.3-beta", "0.0.3-rc", True),
            ("^0.0.3-beta", "0.0.4-0", False),
            ("~1.2.3-beta", "1.2.3-rc", True),
            ("~1.2.3-beta", "1.2.4-rc", False),
            (">=1.2.3-beta <1.2.3", "1.2.3-rc", True),
            (">=1.2.3-beta <1.2.3", "1.2.3", False),
            ("^1.0.0-beta || >=2 <3", "2.0.0-beta", False),
            ("^1.0.0-beta || ^2.0.0-rc.2", "2.0.0-rc.10", True),
            ("^1.0.0-beta || ^2.0.0-rc.2", "2.0.0-rc.1", False),
            ("1.2.3-beta - 2.0.0-rc.2", "2.0.0-rc.1", True),
            ("1.2.3-beta - 2.0.0-rc.2", "1.5.0-beta", False),
            ("1.2.3-beta - 2.0.0-rc.2", "2.0.0-rc.3", False),
            ("5.20261006.1-alpha", "5.20261006.1-alpha", True),
            ("1.0.0-3", "1.0.0-10", False),
            ("1.0.0-rc.24+one", "1.0.0-rc.24+two", True),
            ("1.0.0+build.01", "1.0.0", True),
        )
        for spec, version, expected in cases:
            with self.subTest(spec=spec, version=version):
                self.assertEqual(matches(version_key(version), compile_range(spec)), expected)

    def test_synthetic_bounds_and_any_normalization(self):
        cases = (
            ("^1 >=2.0.0-alpha", "2.0.0-beta", False),
            ("1.x >=2.0.0-alpha", "2.0.0-beta", False),
            ("~1.2 >=1.3.0-alpha", "1.3.0-beta", False),
            ("<1.2 >=1.2.0-alpha", "1.2.0-beta", False),
            ("<=1.2 >=1.3.0-alpha", "1.3.0-beta", False),
            (">1.2 >=1.3.0-alpha", "1.3.0-beta", False),
            (">=0.0.0 >=0.0.0-alpha", "0.0.0-beta", True),
            ("^0 >=0.0.0-alpha", "0.0.0-beta", True),
            ("* || ^1.0.0-alpha", "1.0.0-beta", False),
            ("^1.0.0-alpha || >=0.0.0", "1.0.0-beta", False),
            ("* >=1.0.0-alpha", "1.0.0-beta", True),
        )
        for spec, version, expected in cases:
            with self.subTest(spec=spec, version=version):
                self.assertEqual(matches(version_key(version), compile_range(spec)), expected)

    def test_zero_core_build_comparator_normalization(self):
        cases = (
            (">=0.0.0+build >=0.0.0-alpha", "0.0.0-beta", False),
            (">=0.0.0-alpha >=0.0.0+build.01", "0.0.0-beta", False),
            (">=0.0.0 >=0.0.0+build >=0.0.0-alpha", "0.0.0-beta", False),
            ("0.0.0+build - 0.0.0-rc", "0.0.0-beta", False),
            ("0.0.0+build - 0.0.0-rc+other", "0.0.0-beta", False),
            (">=0.0.0+build || ^1.0.0-alpha", "1.0.0-beta", True),
            ("^1.0.0-alpha || >=0.0.0+build", "1.0.0-beta", True),
            (">=0.0.0+build >=0.0.0-alpha", "0.0.0+other", True),
            (">=0.0.0 >=0.0.0-alpha", "0.0.0-beta", True),
            ("0.0.0 - 0.0.0-rc", "0.0.0-beta", True),
            ("^0.0.0+build >=0.0.0-alpha", "0.0.0-beta", True),
            ("~0.0.0+build >=0.0.0-alpha", "0.0.0-beta", True),
            ("0.x >=0.0.0-alpha", "0.0.0-beta", True),
            (">=0 >=0.0.0-alpha", "0.0.0-beta", True),
            (">=0.0.0 || ^1.0.0-alpha", "1.0.0-beta", False),
            ("^0.0.0+build >=0.0.1-alpha", "0.0.1-beta", False),
            ("~0.0.0+build >=0.1.0-alpha", "0.1.0-beta", False),
        )
        for spec, version, expected in cases:
            with self.subTest(spec=spec, version=version):
                self.assertEqual(matches(version_key(version), compile_range(spec)), expected)

    def test_reject_unsupported_versions_and_ranges(self):
        for version in ("1.0.0-00", "1.0.0-01.alpha", "1.0.0-alpha..1", "1.0.0-", "1.0.0+",
                        "1.0.0+foo..bar", "1.0.0-1000000000", "1.0.0-alpha_1", "v1.0.0",
                        "1.0.0-rc.1\n", "1.0.0-" + "a" * 256, "01.0.0", "1000000000.0.0"):
            with self.subTest(version=version), self.assertRaises(ScopeError):
                version_key(version)
        for spec in ("latest", "workspace:*", "npm:lib@1", "file:../lib", "v1.0.0", "1.x.2",
                     "^1.0.0-01", "1.2-beta", "1.x+build", "1.0.0 ||", "|| 1", "1 | 2",
                     "1.0.0-rc..1", "1 - 2", ">=*", " 1.0.0", "1.0.0\t<2.0.0"):
            with self.subTest(spec=spec), self.assertRaises(ScopeError):
                compile_range(spec)
        for value in ("1.0.0-alpha", "1.0.0+build"):
            with self.subTest(value=value), self.assertRaises(ScopeError):
                stable_version(value)


class NpmSemverGraphTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        main = {"name": "fixture", "version": "1.0.0-rc.1", "packageManager": "npm@10.9.2",
                "workspaces": ["apps/*"], "dependencies": {"lib": "^1.0.0-beta.2",
                "@fixture/client": "^1.0.0-beta.2", "parent": "1.0.0"}}
        member = {"name": "@fixture/client", "version": "1.0.0-beta.10+workspace",
                  "dependencies": {"lib": "^2.0.0-rc.2"}}
        self.docs = {
            "package.json": main, "apps/client/package.json": member,
            "tools/empty/package.json": {"name": "empty", "version": "1.0.0+local"},
            "package-lock.json": self.lock(main, {
                "apps/client": member,
                "node_modules/@fixture/client": {"link": True, "resolved": "apps/client"},
                "node_modules/lib": self.external("lib", "1.0.0-beta.10+root", engines={"iojs": ">=1.0.0"}),
                "apps/client/node_modules/lib": self.external("lib", "2.0.0-rc.24+one"),
                "node_modules/parent": self.external("parent", "1.0.0", dependencies={"leaf": "^1.0.0-beta.2"},
                    peerDependencies={"lib": "^1.0.0-beta.2"}),
                "node_modules/leaf": self.external("leaf", "1.0.0-beta.10"),
            }),
            "apps/client/package-lock.json": self.lock(member, {
                "node_modules/lib": self.external("lib", "2.0.0-rc.24+two"),
            }),
        }

    @staticmethod
    def external(name, version, **fields):
        import base64
        return {"version": version,
                "resolved": f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz",
                "integrity": "sha512-" + base64.b64encode(bytes(64)).decode(), **fields}

    @staticmethod
    def lock(manifest, entries):
        import copy
        return {"name": manifest["name"], "version": manifest["version"], "lockfileVersion": 3,
                "packages": copy.deepcopy({"": manifest, **entries})}

    def inventory(self):
        import json
        from security_npm_resolution import strict_npm_inventory
        for path, data in self.docs.items():
            dest = self.root / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(json.dumps(data))
        return strict_npm_inventory(self.root, list(self.docs), npm_manager="npm@10.9.2",
                                    standalone_manifests=["tools/empty/package.json"])

    def reject(self, change, reason):
        import copy
        original = copy.deepcopy(self.docs)
        try:
            change(self.docs)
            with self.assertRaisesRegex(ScopeError, reason):
                self.inventory()
        finally:
            self.docs = original

    def test_graph_prerelease_workspace_and_exact_raw_build_identity(self):
        self.assertEqual(self.inventory(), {
            "package-lock.json": {("lib", "1.0.0-beta.10+root"), ("lib", "2.0.0-rc.24+one"),
                                  ("parent", "1.0.0"), ("leaf", "1.0.0-beta.10")},
            "apps/client/package-lock.json": {("lib", "2.0.0-rc.24+two")},
        })

    def test_graph_rejects_wrong_prerelease_core_or_order(self):
        cases = (("package-lock.json", "node_modules/lib", "1.0.0-beta.1"),
                 ("package-lock.json", "node_modules/lib", "1.1.0-beta.10"),
                 ("package-lock.json", "apps/client/node_modules/lib", "2.0.0-rc.1"),
                 ("apps/client/package-lock.json", "node_modules/lib", "2.1.0-rc.24"),
                 ("package-lock.json", "node_modules/leaf", "1.0.0-beta.1"))
        for lock, path, version in cases:
            with self.subTest(lock=lock, path=path, version=version):
                self.reject(lambda d: d[lock]["packages"].update({path: self.external(path.rsplit("/", 1)[-1], version)}),
                            "Locked version violates dependency constraint")
        def stable_only(d):
            d["package.json"]["dependencies"]["lib"] = "^1.0.0"
            d["package-lock.json"]["packages"][""]["dependencies"]["lib"] = "^1.0.0"
        self.reject(stable_only, "Locked version violates dependency constraint")
        self.reject(lambda d: d["package-lock.json"]["packages"].update({"node_modules/lib": self.external("lib", "1.0.0-beta.01")}),
                    "Unsupported numeric npm prerelease identifier")

    def test_graph_zero_core_build_constraint(self):
        import copy
        self.docs["package.json"]["dependencies"]["zero"] = ">=0.0.0 >=0.0.0-alpha"
        packages = self.docs["package-lock.json"]["packages"]
        packages[""] = copy.deepcopy(self.docs["package.json"])
        packages["node_modules/zero"] = self.external("zero", "0.0.0-beta+locked")
        expected = self.inventory()
        self.assertIn(("zero", "0.0.0-beta+locked"), expected["package-lock.json"])
        for spec in (">=0.0.0+build >=0.0.0-alpha", "0.0.0+build - 0.0.0-rc"):
            with self.subTest(spec=spec):
                def change(d):
                    d["package.json"]["dependencies"]["zero"] = spec
                    d["package-lock.json"]["packages"][""]["dependencies"]["zero"] = spec
                self.reject(change, "Locked version violates dependency constraint")
        for spec in ("^0.0.0+build >=0.0.0-alpha", "~0.0.0+build >=0.0.0-alpha"):
            with self.subTest(spec=spec):
                self.docs["package.json"]["dependencies"]["zero"] = spec
                self.docs["package-lock.json"]["packages"][""]["dependencies"]["zero"] = spec
                self.assertEqual(self.inventory(), expected)
        self.reject(lambda d: d["package-lock.json"]["packages"]["node_modules/parent"]["dependencies"].update(
            zero=">=0.0.0+build >=0.0.0-alpha"), "Locked version violates dependency constraint")
        self.assertEqual(self.inventory(), expected)

    def test_external_legacy_engine_metadata_is_not_project_manager_authority(self):
        expected = self.inventory()
        for lock, path in (("package-lock.json", ""), ("package-lock.json", "apps/client"),
                           ("apps/client/package-lock.json", "")):
            self.reject(lambda d: d[lock]["packages"][path].update(engines={"iojs": ">=1.0.0"}),
                        "Unsupported engine policy")
        for path in ("package.json", "apps/client/package.json", "tools/empty/package.json"):
            self.reject(lambda d: d[path].update(engines={"iojs": ">=1.0.0"}), "Unsupported engine policy")
        self.reject(lambda d: d["package-lock.json"].update(engines={"iojs": ">=1.0.0"}), "Unsupported engine policy")
        for engines, reason in (({"iojs": {}}, "Unsupported engine policy"),
                                ({"iojs": "latest"}, "Unsupported npm range token"),
                                ({"yarn": "*"}, "Unsupported engine policy"),
                                ({"iojs": ">=1.0.0", "npm": "^11"}, "Npm manager violates engine constraint")):
            with self.subTest(engines=engines):
                self.reject(lambda d: d["package-lock.json"]["packages"]["node_modules/lib"].update(engines=engines), reason)
        self.reject(lambda d: d["package-lock.json"]["packages"]["node_modules/lib"].update(volta={"npm": "11.0.0"}),
                    "Unsupported Volta toolchain policy")
        self.assertEqual(self.inventory(), expected)


if __name__ == "__main__":
    unittest.main()
