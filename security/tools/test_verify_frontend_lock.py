"""Regression checks for graph drift that a version-only comparison misses."""
import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("verifier", Path(__file__).with_name("verify_frontend_lock.py"))
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


class GraphTests(unittest.TestCase):
    def setUp(self):
        self.manifest = {"dependencies": {"app": "^1"}}
        self.npm = {"lockfileVersion": 3, "packages": {
            "": copy.deepcopy(self.manifest),
            "node_modules/app": {"version": "1.2.3", "resolved": "https://registry.npmjs.org/app.tgz", "integrity": "sha512-app", "dependencies": {"leaf": "^2"}, "peerDependencies": {"peer": "^3", "absent": "*"}, "peerDependenciesMeta": {"absent": {"optional": True}}},
            "node_modules/leaf": {"version": "2.3.4", "resolved": "https://registry.npmjs.org/leaf.tgz", "integrity": "sha512-leaf", "os": ["linux"], "cpu": ["x64"]},
            "node_modules/peer": {"version": "3.4.5", "resolved": "https://registry.npmjs.org/peer.tgz", "integrity": "sha512-peer"}}}
        self.pnpm = {"lockfileVersion": "9.0", "settings": {"autoInstallPeers": False, "excludeLinksFromLockfile": False}, "importers": {".": {"dependencies": {"app": {"specifier": "^1", "version": "1.2.3"}}}}, "packages": {}, "snapshots": {"app@1.2.3": {"dependencies": {"leaf": "2.3.4", "peer": "3.4.5"}}, "leaf@2.3.4": {}, "peer@3.4.5": {}}}
        for location, item in self.npm["packages"].items():
            if location:
                key = location.split("node_modules/")[-1] + "@" + item["version"]
                self.pnpm["packages"][key] = {"resolution": {"integrity": item["integrity"], "tarball": item["resolved"]}, **{field: item[field] for field in ("os", "cpu", "peerDependencies", "peerDependenciesMeta") if field in item}}

    def errors(self):
        return verifier.compare(self.manifest, self.npm, self.pnpm)[0]

    def test_equivalent_graph(self):
        self.assertEqual([], self.errors())

    def test_peer_removed(self):
        del self.pnpm["snapshots"]["app@1.2.3"]["dependencies"]["peer"]
        self.assertTrue(self.errors())

    def test_optional_peer_auto_added(self):
        self.pnpm["snapshots"]["app@1.2.3"]["dependencies"]["absent"] = "1.2.3"
        self.assertTrue(self.errors())

    def test_hash_or_url_drift(self):
        self.pnpm["packages"]["leaf@2.3.4"]["resolution"]["tarball"] = "https://evil.invalid/leaf.tgz"
        self.assertTrue(self.errors())

    def test_platform_metadata_loss(self):
        del self.pnpm["packages"]["leaf@2.3.4"]["cpu"]
        self.assertTrue(self.errors())

    def test_importer_specifier_drift(self):
        self.pnpm["importers"]["."]["dependencies"]["app"]["specifier"] = "*"
        self.assertTrue(self.errors())

    def test_added_snapshot(self):
        self.pnpm["snapshots"]["intruder@1.2.3"] = {}
        self.assertTrue(self.errors())

    def test_nested_resolution_changes_edge(self):
        self.npm["packages"]["node_modules/app/node_modules/leaf"] = {**self.npm["packages"]["node_modules/leaf"], "version": "2.9.9"}
        self.assertTrue(self.errors())

    def test_conflicting_duplicate_context(self):
        self.npm["packages"]["node_modules/other/node_modules/app"] = copy.deepcopy(self.npm["packages"]["node_modules/app"])
        self.npm["packages"]["node_modules/other/node_modules/peer"] = {**self.npm["packages"]["node_modules/peer"], "version": "3.9.9"}
        self.assertTrue(any("Multiple effective" in err for err in self.errors()))

    def test_optional_edge_becomes_required(self):
        item = self.npm["packages"]["node_modules/app"]
        item["optionalDependencies"] = item.pop("dependencies")
        self.assertTrue(self.errors())

    def test_optional_peer_cannot_hide_missing_required_edge(self):
        item = self.npm["packages"]["node_modules/app"]
        item["dependencies"]["missing"] = "*"
        item["peerDependencies"]["missing"] = "*"
        item["peerDependenciesMeta"]["missing"] = {"optional": True}
        self.assertTrue(any("Missing required" in err for err in self.errors()))

    def test_duplicate_identity_cannot_replace_metadata(self):
        self.npm["packages"]["node_modules/app/node_modules/leaf"] = {**self.npm["packages"]["node_modules/leaf"], "engines": {"node": ">=999"}}
        self.assertTrue(any("Conflicting duplicate" in err for err in self.errors()))


if __name__ == "__main__":
    unittest.main()
