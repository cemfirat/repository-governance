import base64
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from security_npm_scope import ScopeError, npm_inventory, verify_npm_report


def external(name, version):
    return {"version": version,
            "resolved": f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz",
            "integrity": "sha512-" + base64.b64encode(bytes(64)).decode()}


def package(name, version="1.0.0", **fields):
    return dict(name=name, version=version, **fields)


def lock(manifest, entries):
    return dict(name=manifest["name"], version=manifest["version"], lockfileVersion=3,
                packages=copy.deepcopy({"": manifest, **entries}))


class NpmScopeTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        main = package("fixture", workspaces=["apps/*"], devDependencies={"lib": "1.0.0"})
        member = package("@fixture/app", dependencies={"lib": "2.0.0"})
        self.docs = {
            "package.json": main,
            "apps/client/package.json": member,
            "tools/empty/package.json": package("empty"),
            "package-lock.json": lock(main, {
                "apps/client": member,
                "node_modules/@fixture/app": {"link": True, "resolved": "apps/client"},
                "node_modules/lib": external("lib", "1.0.0"),
                "apps/client/node_modules/lib": external("lib", "2.0.0"),
                "node_modules/optional": {**external("optional", "3.0.0"), "optional": True},
            }),
            "apps/client/package-lock.json": lock(member, {"node_modules/lib": external("lib", "2.0.0")}),
        }

    def inventory(self):
        for path, data in self.docs.items():
            dest = self.root / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(json.dumps(data))
        return npm_inventory(self.root, list(self.docs))

    def reject(self, change, message=None):
        original = copy.deepcopy(self.docs)
        try:
            change(self.docs)
            rejection = (self.assertRaises(ScopeError) if message is None
                         else self.assertRaisesRegex(ScopeError, message))
            with rejection:
                self.inventory()
        finally:
            self.docs = original

    def test_exact_inventory_per_root(self):
        self.assertEqual(self.inventory(), {
            "package-lock.json": {("lib", "1.0.0"), ("lib", "2.0.0"), ("optional", "3.0.0")},
            "apps/client/package-lock.json": {("lib", "2.0.0")},
        })

    def test_scope_and_paths_fail_closed(self):
        for change in (
            lambda d: d.pop("package-lock.json"),
            lambda d: d.pop("apps/client/package.json"),
            lambda d: d.update({"other/package.json": package("other", dependencies={"lib": "1.0.0"})}),
            lambda d: d.update({"tools/empty/package.json": package("empty", peerDependencies={"lib": "*"})}),
            lambda d: d.update({"other/pnpm-lock.yaml": {}}),
            lambda d: d.update({"other/npm-shrinkwrap.json": {}}),
            lambda d: d.update({"./other/package.json": package("other")}),
            lambda d: d["package.json"].update(workspaces=["**/client"]),
            lambda d: d["package.json"].update(workspaces=["apps/*", "apps/client"]),
        ):
            with self.subTest(change=change):
                self.reject(change)

    def test_stale_snapshots_and_unresolved_links(self):
        for change in (
            lambda d: d["apps/client/package.json"].update(dependencies={"lib": "9.0.0"}),
            lambda d: d["package.json"].update(devDependencies={"different": "1.0.0"}),
            lambda d: d["package-lock.json"]["packages"]["node_modules/@fixture/app"].update(resolved="../outside"),
            lambda d: d["package-lock.json"]["packages"].pop("node_modules/@fixture/app"),
            lambda d: d["apps/client/package-lock.json"]["packages"].update({"../outside": package("outside")}),
            lambda d: d["apps/client/package-lock.json"]["packages"]["node_modules/lib"].update(link=True, resolved="../outside"),
            lambda d: d["package-lock.json"]["packages"].pop("node_modules/lib"),
        ):
            with self.subTest(change=change):
                self.reject(change)

    def test_registry_origin_and_integrity(self):
        for update in ({"resolved": None}, {"integrity": None}, {"integrity": "sha512-invalid"},
                       {"resolved": "https://elsewhere.invalid/lib/-/lib-2.0.0.tgz"},
                       {"resolved": "https://registry.npmjs.org/other/-/other-2.0.0.tgz"},
                       {"name": "alias"}, {"link": 1}, {"version": "not-a-version"}):
            with self.subTest(update=update):
                self.reject(lambda d: d["apps/client/package-lock.json"]["packages"]["node_modules/lib"].update(update))

    def test_registry_raw_url_is_canonical(self):
        scoped = "node_modules/@fixture/extra"
        self.docs["package-lock.json"]["packages"][scoped] = external("@fixture/extra", "1.2.3")
        expected = self.inventory()
        self.assertIn(("@fixture/extra", "1.2.3"), expected["package-lock.json"])
        self.assertIn(("lib", "2.0.0"), expected["apps/client/package-lock.json"])
        for lock_path, package_path in (("package-lock.json", scoped),
                                        ("apps/client/package-lock.json", "node_modules/lib")):
            canonical = self.docs[lock_path]["packages"][package_path]["resolved"]
            altered = ("\x00" + canonical, "\x01" + canonical, "\x1f" + canonical,
                       " " + canonical, canonical + "?", canonical + "#", canonical + "?#",
                       "HTTPS" + canonical[5:], canonical.replace("registry.npmjs.org", "registry.npmjs.org:443"),
                       canonical.replace("registry.npmjs.org", "user@registry.npmjs.org"))
            for url in altered:
                with self.subTest(lock=lock_path, url=url):
                    self.reject(lambda d: d[lock_path]["packages"][package_path].update(resolved=url),
                                "Unsupported or mismatched package origin")

    def test_local_declaration_link_and_external_fields(self):
        expected = self.inventory()
        local_entries = (("package-lock.json", ""), ("package-lock.json", "apps/client"),
                         ("apps/client/package-lock.json", ""))
        for lock_path, package_path in local_entries:
            self.docs[lock_path]["packages"][package_path]["link"] = False
        self.assertEqual(expected, self.inventory())
        for lock_path, package_path in local_entries:
            for flag in (0, 1, None, "", [], True, "false"):
                with self.subTest(lock=lock_path, entry=package_path, flag=flag):
                    self.reject(lambda d: d[lock_path]["packages"][package_path].update(link=flag),
                                "Invalid local declaration link flag")
            for fields in ({"resolved": None}, {"resolved": "registry-artifact"},
                           {"integrity": None}, {"integrity": "invalid"},
                           {"inBundle": False}, {"inBundle": True}):
                with self.subTest(lock=lock_path, entry=package_path, fields=fields):
                    self.reject(lambda d: d[lock_path]["packages"][package_path].update(fields),
                                "External package metadata in local declaration")

    def test_workspace_link_is_pure_reference(self):
        expected = self.inventory()
        for fields in ({"version": "1.0.0"}, {"integrity": "invalid"}, {"name": "@fixture/app"},
                       {"inBundle": False}, {"dev": True}, {"dependencies": {}},
                       {"version": "1.0.0", "integrity": "invalid"}):
            with self.subTest(fields=fields):
                self.reject(lambda d: d["package-lock.json"]["packages"]["node_modules/@fixture/app"].update(fields),
                            "Unsupported workspace link fields")
        self.assertEqual(expected, self.inventory())

    def test_duplicate_or_malformed_json_rejected(self):
        self.inventory()
        for raw in ('{"name":"a","name":"b"}', '{', '{"number":NaN}'):
            (self.root / "package.json").write_text(raw)
            with self.subTest(raw=raw), self.assertRaises(ScopeError):
                npm_inventory(self.root, list(self.docs))
        with self.assertRaises(ScopeError):
            npm_inventory(self.root, list(self.docs) + ["package.json"])

    def test_report_lock_roots_are_not_interchangeable(self):
        expected = self.inventory()
        def row(target, pairs):
            return {"Target": target, "Packages": [{"Name": n, "Version": v} for n, v in sorted(pairs)]}
        def report(*rows):
            return {"SchemaVersion": 2, "ArtifactName": "synthetic", "Results": list(rows)}
        root = row("package-lock.json", expected["package-lock.json"])
        nested = row("apps/client/package-lock.json", expected["apps/client/package-lock.json"])
        verify_npm_report(report(root, nested), self.root, expected)
        verify_npm_report(report(root, dict(nested, Target=str(self.root / nested["Target"]))), self.root, expected)
        for rows in ((root,), (root, dict(nested, Target="elsewhere/package-lock.json")),
                     (root, row(nested["Target"], {("lib", "1.0.0")})),
                     (row(root["Target"], {("lib", "1.0.0"), ("optional", "3.0.0")}), nested),
                     (root, dict(nested, Packages=None)), (root, {"Target": []})):
            with self.subTest(rows=rows), self.assertRaises(ScopeError):
                verify_npm_report(report(*rows), self.root, expected)


if __name__ == "__main__":
    unittest.main()
