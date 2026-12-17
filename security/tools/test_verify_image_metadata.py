"""Mutation checks for the static metadata verifier; never run image contents."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest

verify = runpy.run_path(str(Path(__file__).with_name("verify_image_metadata.py")))


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.evidence = self.root / "security" / "evidence"
        self.evidence.mkdir(parents=True)
        self.report = {"images": {}}
        for name, repo in verify["IMAGE_REPOSITORIES"].items():
            layer = {"digest": digest(b"layer"), "size": 5}
            config = {"os": "linux", "architecture": "amd64",
                      "rootfs": {"diff_ids": [digest(b"uncompressed")]},
                      "config": {"Env": ["NODE_VERSION=1", "PYTHON_VERSION=1"],
                                 "Labels": {"org.opencontainers.image.version": "1"}}}
            config_bytes = self.write(name, "config", config)
            manifest = {"schemaVersion": 2, "config": {"digest": digest(config_bytes), "size": len(config_bytes)},
                        "layers": [layer]}
            manifest_bytes = self.write(name, "manifest", manifest)
            index = {"schemaVersion": 2, "manifests": [{"digest": digest(manifest_bytes), "size": len(manifest_bytes),
                     "platform": {"architecture": "amd64", "os": "linux"}}]}
            index_bytes = json.dumps(index).encode()
            (self.evidence / (name + "-index.json")).write_bytes(index_bytes)
            self.write(name, "verified-inventory", {"image": repo + "@" + digest(manifest_bytes),
                       "layers": [{**layer, "sha256Verified": True,
                                   "diffId": digest(b"uncompressed"), "diffIdVerified": True}]})
            self.report["images"][name] = {"manifestDigest": digest(manifest_bytes), "indexDigest": digest(index_bytes),
                                            "version": "1", "platform": "linux/amd64"}

    def write(self, name, kind, value):
        raw = json.dumps(value).encode()
        (self.evidence / (name + "-amd64-" + kind + ".json")).write_bytes(raw)
        return raw

    def errors(self):
        return verify["validate_image_metadata"](self.root, self.report)

    def test_valid_metadata_chain_passes(self):
        self.assertEqual(self.errors(), [])

    def test_reformatting_each_hashed_metadata_kind_is_rejected(self):
        for suffix in ("index.json", "amd64-manifest.json", "amd64-config.json"):
            with self.subTest(suffix=suffix):
                path = self.evidence / ("node-" + suffix)
                raw = path.read_bytes()
                path.write_bytes(raw + b"\n")
                self.assertTrue(any("SHA-256 mismatch" in error for error in self.errors()))
                path.write_bytes(raw)

    def test_inventory_identity_size_and_verification_drift_are_rejected(self):
        path = self.evidence / "node-amd64-verified-inventory.json"
        original = json.loads(path.read_bytes())
        for field in ("identity", "size", "verified", "diffId", "diffIdVerified"):
            with self.subTest(field=field):
                value = copy.deepcopy(original)
                if field == "identity":
                    value["image"] = "unreviewed@" + digest(b"other")
                elif field == "size":
                    value["layers"][0]["size"] += 1
                elif field == "verified":
                    value["layers"][0]["sha256Verified"] = False
                elif field == "diffId":
                    value["layers"][0]["diffId"] = digest(b"wrong-uncompressed")
                else:
                    value["layers"][0]["diffIdVerified"] = False
                path.write_text(json.dumps(value))
                self.assertTrue(self.errors())

    def test_platform_and_version_drift_are_rejected(self):
        original = copy.deepcopy(self.report)
        for key, value in (("platform", "linux/arm64"), ("version", "2")):
            with self.subTest(key=key):
                self.report = copy.deepcopy(original)
                self.report["images"]["python"][key] = value
                self.assertTrue(self.errors())

    def test_inherited_onbuild_instruction_is_rejected(self):
        path = self.evidence / "node-amd64-config.json"
        value = json.loads(path.read_bytes())
        value["config"]["OnBuild"] = ["RUN unexpected-command"]
        path.write_text(json.dumps(value))
        self.assertTrue(any("unexpected inherited ONBUILD" in error for error in self.errors()))

    def test_duplicate_keys_missing_files_and_malformed_records_are_rejected(self):
        path = self.evidence / "node-amd64-config.json"
        path.write_bytes(b'{"os":"linux","os":"windows"}')
        self.assertTrue(any("Duplicate JSON key" in error for error in self.errors()))
        path.unlink()
        self.assertTrue(self.errors())
        self.report["images"]["node"] = []
        self.assertTrue(self.errors())

    def test_missing_and_extra_images_are_rejected(self):
        original = copy.deepcopy(self.report)
        del self.report["images"]["node"]
        self.assertTrue(self.errors())
        self.report = original
        self.report["images"]["unexpected"] = {}
        self.assertTrue(self.errors())


if __name__ == "__main__":
    unittest.main()
