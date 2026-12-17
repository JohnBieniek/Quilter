"""Standard-library tests of proof parsing and fail-closed Alpine mutations."""
import base64
import copy
import io
import json
from pathlib import Path
import runpy
import tempfile
import tarfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
M = runpy.run_path(str(ROOT / "security/tools/verify_alpine_patch_plan.py"))


class AlpinePlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original_plan = M["read_json"](ROOT / "security/evidence/alpine-patch-plan.json")
        cls.original_bases = M["read_json"](ROOT / "security/evidence/alpine-base-review.json")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.evidence = self.root / "security/evidence"
        self.evidence.mkdir(parents=True)
        self.plan = copy.deepcopy(self.original_plan)
        self.bases = copy.deepcopy(self.original_bases)
        for base in self.bases["images"].values():
            name = base["apkDatabase"]["file"]
            (self.evidence / name).write_bytes((ROOT / "security/evidence" / name).read_bytes())
        for filename in M["OS_EVIDENCE_FILES"]:
            (self.evidence / filename).write_bytes((ROOT / "security/evidence" / filename).read_bytes())

    def verify(self):
        for filename, value in (("alpine-patch-plan.json", self.plan), ("alpine-base-review.json", self.bases)):
            (self.evidence / filename).write_text(json.dumps(value), encoding="utf-8")
        return M["verify"](self.root)

    def blocked(self, text):
        result = self.verify()
        self.assertEqual(result["status"], "fail")
        self.assertIn(text, " ".join(result["errors"]))

    def test_actual_authentication_and_complete_closure(self):
        result = self.verify()
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["images"]["node"]["dependencyCount"], 31)
        self.assertEqual(result["images"]["python"]["dependencyCount"], 57)
        self.assertTrue(all(result[flag] is False for flag in M["FALSE_FLAGS"]))

    def test_descriptive_input_hashes_ignore_crlf(self):
        self.verify()
        descriptive = ["alpine-patch-plan.json", "alpine-base-review.json", *[name for name in M["OS_EVIDENCE_FILES"] if not name.endswith("-security.json")]]
        for filename in descriptive:
            path = self.evidence / filename
            parsed = M["read_json"](path)
            path.write_bytes((json.dumps(parsed, indent=2) + "\n").encode())
        before = M["verify"](self.root)
        self.assertEqual(before["errors"], [])
        for filename in descriptive:
            path = self.evidence / filename
            path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
        after = M["verify"](self.root)
        self.assertEqual(after["errors"], [])
        self.assertEqual(before["inputHashes"], after["inputHashes"])

    def test_signature_mutation(self):
        item = self.plan["packages"]["busybox"]
        stream = M["split_gzip"](base64.b64decode(item["signatureGzipBase64"]), 1)[0][1]
        records = M["tar_members"](stream)
        signature = next(iter(records.values()))["data"]
        control = base64.b64decode(item["controlGzipBase64"])
        with self.assertRaisesRegex(ValueError, "signature verification"):
            M["verify_rsa_sha1"](control, bytes([signature[0] ^ 1]) + signature[1:], self.plan["signingKey"]["pem"])

    def test_rsa_out_of_range_rejected(self):
        pem = self.plan["signingKey"]["pem"]
        n, _ = M["rsa_public_key"](pem)
        with self.assertRaisesRegex(ValueError, "signature size"):
            M["verify_rsa_sha1"](b"test", n.to_bytes((n.bit_length() + 7) // 8, "big"), pem)

    def test_changed_key(self):
        self.plan["signingKey"]["pem"] += "\n"
        self.blocked("Untrusted")

    def test_changed_index(self):
        raw = base64.b64decode(self.plan["index"]["gzipBase64"])
        self.plan["index"]["gzipBase64"] = base64.b64encode(raw[:-1] + bytes([raw[-1] ^ 1])).decode()
        self.blocked("Changed reviewed Alpine index")

    def test_changed_archive_pin(self):
        self.plan["packages"]["busybox"]["sha256"] = "f" * 64
        self.blocked("APK identity")

    def test_older_patch_version_is_rejected(self):
        self.plan["packages"]["busybox"]["version"] = "1.38.0-r12"
        self.blocked("APK identity")

    def test_changed_control(self):
        self.plan["packages"]["busybox"]["controlGzipBase64"] = base64.b64encode(b"invalid").decode()
        self.blocked("APK control")

    def test_changed_payload_inspection(self):
        self.plan["packages"]["busybox"]["payloadMembers"].pop()
        self.blocked("payload metadata")

    def test_changed_script_text(self):
        self.plan["packages"]["busybox"]["scripts"][".post-upgrade"]["text"] += "echo hidden\n"
        self.blocked("package script")

    def test_removed_companion_patch(self):
        self.plan["images"]["node"]["packageNames"].remove("busybox-binsh")
        self.blocked("patch targets")

    def test_unexecuted_flags_must_remain_false(self):
        self.plan["patchesApplied"] = True
        self.blocked("unapplied and unexecuted")

    def test_changed_installed_database(self):
        path = self.evidence / self.bases["images"]["node"]["apkDatabase"]["file"]
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
        self.blocked("base APK database")

    def test_old_script_change(self):
        members = self.bases["images"]["node"]["files"]["lib/apk/db/scripts.tar.gz"]["members"]
        key = next(key for key in members if key.startswith("busybox-") and key.endswith("post-upgrade"))
        members[key]["text"] += "echo hidden\n"
        self.blocked("complete base file map")

    def test_commit_hook_present(self):
        self.bases["images"]["node"]["filesystemPaths"].append("etc/apk/commit_hooks.d/hidden")
        self.blocked("commit hook")

    def test_optional_trigger_executable_present(self):
        self.bases["images"]["node"]["filesystemPaths"].append("bin/busybox-extras")
        self.blocked("optional trigger executable")

    def test_trigger_identity_change(self):
        record = self.bases["images"]["node"]["files"]["lib/apk/db/triggers"]
        record["text"] = record["text"].replace("/bin /usr/bin", "/changed /usr/bin")
        record["sha256"] = M["sha256"](record["text"].encode())
        record["size"] = len(record["text"].encode())
        self.blocked("complete base file map")

    def test_deleted_trigger_rehash_cannot_hide_coverage(self):
        record = self.bases["images"]["python"]["files"]["lib/apk/db/triggers"]
        record["text"] = ""
        record["sha256"] = M["sha256"](b"")
        record["size"] = 0
        self.blocked("complete base file map")

    def test_deleted_world_constraint_rehash_cannot_hide_coverage(self):
        record = self.bases["images"]["node"]["files"]["etc/apk/world"]
        record["text"] = record["text"].replace("libatomic\n", "")
        record["sha256"] = M["sha256"](record["text"].encode())
        record["size"] = len(record["text"].encode())
        self.blocked("complete base file map")

    def test_deleted_unpatched_package_script_rejected(self):
        members = self.bases["images"]["python"]["files"]["lib/apk/db/scripts.tar.gz"]["members"]
        key = next(key for key in members if key.startswith("ca-certificates-"))
        del members[key]
        self.blocked("complete base file map")

    def test_rewritten_database_hash_cannot_hide_removed_package(self):
        db = self.bases["images"]["node"]["apkDatabase"]
        path = self.evidence / db["file"]
        changed = path.read_bytes().split(b"\n\n", 1)[1]
        path.write_bytes(changed)
        db["sha256"] = M["sha256"](changed)
        db["size"] = len(changed)
        self.blocked("base APK database")

    def test_image_wrapper_must_match_exact_base(self):
        self.verify()
        images = {"images": {name: {"manifestDigest": digest, "immutableReference": self.bases["images"][name]["image"]} for name, digest in M["IMAGE_DIGESTS"].items()}}
        self.assertEqual(M["verify"](self.root, images)["errors"], [])
        images["images"]["node"]["manifestDigest"] = "sha256:" + "f" * 64
        self.assertIn("Image report", " ".join(M["verify"](self.root, images)["errors"]))

    def test_full_projected_advisory_coverage(self):
        report = M["compute_os_review"](self.root, self.plan, self.bases)
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["projectedPackageCount"], 48)
        self.assertEqual(len(report["originalFindings"]), 25)
        self.assertEqual(report["osv"]["projectedIdentityCount"], 40)
        self.assertEqual(report["osv"]["positiveControlAdvisoryCount"], 5)

    def test_omitted_advisory_coverage_row(self):
        path = self.evidence / "alpine-os-advisories.json"
        report = M["read_json"](path)
        report["coverage"]["node"].pop()
        path.write_text(json.dumps(report), encoding="utf-8")
        self.blocked("incomplete projected Alpine advisory report")

    def test_omitted_osv_query(self):
        path = self.evidence / "alpine-osv-queries.json"
        report = M["read_json"](path)
        report["queries"].pop()
        path.write_text(json.dumps(report), encoding="utf-8")
        self.blocked("query coverage")

    def test_changed_security_database(self):
        path = self.evidence / "alpine-v3.25-main-security.json"
        report = json.loads(path.read_bytes())
        report["packages"] = []
        path.write_text(json.dumps(report), encoding="utf-8")
        self.blocked("security database")

    def test_empty_osv_positive_control_rejected(self):
        path = self.evidence / "alpine-osv-queries.json"
        report = M["read_json"](path)
        report["response"]["results"][-1] = {}
        report["responseRaw"] = json.dumps(report["response"])
        report["rawResponseSha256"] = M["sha256"](report["responseRaw"].encode())
        path.write_text(json.dumps(report), encoding="utf-8")
        self.blocked("reviewed OSV response")

    def test_osv_fixed_boundary(self):
        record = json.loads(M["read_json"](self.evidence / "alpine-osv-advisories.json")["records"]["ALPINE-CVE-2026-38755"]["raw"])
        self.assertTrue(M["osv_affected"](record, "busybox", "1.38.0-r12"))
        self.assertFalse(M["osv_affected"](record, "busybox", "1.38.0-r13"))

    def test_database_duplicate_package(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            M["parse_database"]("P:a\nV:1\n\nP:a\nV:2\n")

    def test_unmet_reverse_constraint(self):
        packages = {"a": {"V": "2", "D": ""}, "b": {"V": "1", "D": "a=1"}}
        with self.assertRaisesRegex(ValueError, "Unsatisfied"):
            M["closure"](packages)

    def test_versioned_provides_and_conflict(self):
        packages = {"a": {"V": "2", "p": "so:library=3"}, "b": {"V": "1", "D": "so:library>=2"}}
        self.assertEqual(M["closure"](packages)["dependencyCount"], 1)
        packages["b"]["D"] = "!so:library>=2"
        with self.assertRaisesRegex(ValueError, "Unsatisfied"):
            M["closure"](packages)

    def test_conflicting_versioned_providers(self):
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            M["closure"]({"a": {"V": "1", "p": "shared=2"}, "b": {"V": "1", "p": "shared"}})

    def test_world_constraint_checked(self):
        with self.assertRaisesRegex(ValueError, "world"):
            M["closure"]({"a": {"V": "1"}}, ["a=2"])

    def test_unsupported_dependency_syntax(self):
        for value in ("pkg~1", "pkg@testing", "pkg><hash", "pkg|other"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                M["dependency"](value)

    def test_alpine_version_order(self):
        ordered = ["1_alpha", "1_beta", "1_pre", "1_rc", "1", "1-r1", "1_p1", "1.1", "2"]
        for left, right in zip(ordered, ordered[1:]):
            self.assertLess(M["compare_versions"](left, right), 0, (left, right))
        self.assertGreater(M["compare_versions"]("1.2.6-r7", "1.2.3_git20230424"), 0)
        self.assertGreater(M["compare_versions"]("1.38.0-r13", "1.38.0-r9"), 0)
        self.assertEqual(M["compare_versions"]("1.2.6-r7", "1.2.6-r7"), 0)

    def test_invalid_version_rejected(self):
        for version in ("1_bad", "1-rc1", "1..2", "1~XYZ", "1-r"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                M["version_tokens"](version)

    def test_gzip_trailing_bytes_rejected(self):
        raw = base64.b64decode(self.plan["packages"]["busybox"]["controlGzipBase64"])
        with self.assertRaisesRegex(ValueError, "trailer"):
            M["split_gzip"](raw + b"hidden")

    def test_tar_path_alias_rejected(self):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w") as archive:
            for name in ("file", "./file"):
                item = tarfile.TarInfo(name)
                item.size = 1
                archive.addfile(item, io.BytesIO(b"x"))
        with self.assertRaisesRegex(ValueError, "archive member"):
            M["tar_members"](output.getvalue())


if __name__ == "__main__":
    unittest.main()
