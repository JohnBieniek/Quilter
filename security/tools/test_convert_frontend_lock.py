"""Inert-data checks for the restricted lock converter; no package execution."""
import copy
from pathlib import Path
import runpy
import unittest

converter = runpy.run_path(str(Path(__file__).with_name("convert_frontend_lock.py")))

class ConversionTests(unittest.TestCase):
    def setUp(self):
        self.manifest = {"dependencies": {"parent": "^1.0.0"}}
        self.packages = {"": copy.deepcopy(self.manifest)}
        self.manifests = {}
        self.add("node_modules/parent", "1.0.0", dependencies={"child": "^1.0.0"},
                 peerDependencies={"peer": "^1.0.0", "missing": "^1.0.0"},
                 peerDependenciesMeta={"missing": {"optional": True}})
        self.add("node_modules/child", "1.0.0")
        self.add("node_modules/peer", "1.0.0", bin={"peer": "index.js"}, os=["linux"])

    def add(self, location, version, **fields):
        name = location.rsplit("node_modules/", 1)[-1]
        archive = {"name": name, "version": version, **fields}
        locked = {"version": version, "resolved": "https://registry.npmjs.org/" + name + "/-/archive.tgz",
                  "integrity": "sha512-" + "a" * 86 + "==", **fields}
        self.packages[location] = locked
        self.manifests[name + "@" + version] = archive

    def convert(self):
        return converter["convert"](self.manifest, {"lockfileVersion": 3, "packages": self.packages}, self.manifests)

    def test_preserves_root_graph_peers_optional_absence_and_bin_metadata(self):
        lock, report = self.convert()
        self.assertEqual(lock["lockfileVersion"], "9.0")
        self.assertFalse(lock["settings"]["autoInstallPeers"])
        self.assertEqual(lock["snapshots"]["parent@1.0.0"]["dependencies"], {"child": "1.0.0", "peer": "1.0.0"})
        self.assertEqual(lock["importers"]["."]["dependencies"]["parent"], {"specifier": "^1.0.0", "version": "1.0.0"})
        self.assertTrue(lock["packages"]["peer@1.0.0"]["hasBin"])
        self.assertEqual(lock["packages"]["peer@1.0.0"]["os"], ["linux"])
        self.assertEqual(report["absentOptionalDependencies"], [{"location": "node_modules/parent", "dependency": "missing"}])

    def test_present_optional_peer_remains_optional(self):
        self.add("node_modules/missing", "1.0.0")
        self.packages["node_modules/missing"]["optional"] = True
        lock, report = self.convert()
        self.assertEqual(lock["snapshots"]["parent@1.0.0"]["optionalDependencies"], {"missing": "1.0.0"})
        self.assertTrue(lock["snapshots"]["missing@1.0.0"]["optional"])
        self.assertEqual(report["edgesByLocation"]["node_modules/parent"]["missing"],
                         {"identity": "missing@1.0.0", "kind": "optionalDependencies", "peer": True})

    def test_nested_resolution_is_preserved(self):
        self.add("node_modules/parent/node_modules/child", "1.1.0")
        self.manifest["dependencies"]["child"] = "1.0.0"
        self.packages[""] = copy.deepcopy(self.manifest)
        lock, _ = self.convert()
        self.assertEqual(lock["snapshots"]["parent@1.0.0"]["dependencies"]["child"], "1.1.0")
        self.assertEqual(lock["importers"]["."]["dependencies"]["child"]["version"], "1.0.0")

    def test_conflicting_duplicate_contexts_are_rejected(self):
        self.add("node_modules/other", "1.0.0", dependencies={"parent": "^1.0.0"})
        self.add("node_modules/other/node_modules/parent", "1.0.0", dependencies={"child": "^1.0.0"},
                 peerDependencies={"peer": "^1.0.0", "missing": "^1.0.0"},
                 peerDependenciesMeta={"missing": {"optional": True}})
        self.add("node_modules/other/node_modules/child", "1.1.0")
        with self.assertRaisesRegex(ValueError, "differing effective contexts"):
            self.convert()

    def test_missing_required_edge_is_rejected(self):
        del self.packages["node_modules/peer"]
        with self.assertRaisesRegex(ValueError, "Missing required dependency"):
            self.convert()

    def test_manifest_lock_disagreement_is_rejected(self):
        self.manifests["parent@1.0.0"]["dependencies"] = {"unexpected": "^1.0.0"}
        with self.assertRaisesRegex(ValueError, "disagree"):
            self.convert()

    def test_install_hooks_links_and_unreachable_artifacts_are_rejected(self):
        self.manifests["parent@1.0.0"]["scripts"] = {"install": "unexpected"}
        with self.assertRaisesRegex(ValueError, "hooks"):
            self.convert()
        del self.manifests["parent@1.0.0"]["scripts"]
        self.packages["node_modules/parent"]["link"] = True
        with self.assertRaisesRegex(ValueError, "location"):
            self.convert()
        del self.packages["node_modules/parent"]["link"]
        self.add("node_modules/unreachable", "1.0.0")
        with self.assertRaisesRegex(ValueError, "unreachable"):
            self.convert()

if __name__ == "__main__":
    unittest.main()
