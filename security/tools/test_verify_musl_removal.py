"""Mutation tests against the retained, independently captured base evidence."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import runpy
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE = runpy.run_path(str(Path(__file__).with_name("verify_musl_removal.py")))
VERIFY = MODULE["verify"]
BASE = "security/evidence/alpine-base-review.json"
COMPATIBILITY = "security/evidence/alpine-runtime-compatibility.json"
HISTORICAL = "security/evidence/debian-residual-advisories.json"
FILES = set(MODULE["COMPATIBILITY_INPUTS"]) | {BASE, COMPATIBILITY, HISTORICAL, "security/evidence/reviewed-images.json"}
for _image in ("node", "python"):
    for _suffix in ("-index.json", "-amd64-manifest.json", "-amd64-config.json", "-amd64-verified-inventory.json", "-amd64-apk-installed.txt"):
        FILES.add("security/evidence/" + _image + _suffix)


class MuslRemovalTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="quilter-musl-proof-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        for relative in FILES:
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / relative).read_bytes())
        self.images = self.read("security/evidence/reviewed-images.json")["images"]

    def read(self, relative):
        return json.loads((self.root / relative).read_bytes())

    def write(self, relative, value):
        (self.root / relative).write_bytes((json.dumps(value, indent=2) + "\n").encode())

    def blocked(self, expected):
        result = VERIFY(self.root, self.images)
        self.assertEqual("blocked", result["status"])
        self.assertTrue(any(expected in error for error in result["errors"]), result["errors"])
        self.assertFalse(result["buildExecuted"])
        self.assertFalse(result["packagesInstalled"])
        self.assertFalse(result["runtimeValidated"])

    def test_retained_evidence_proves_only_scoped_component_removal(self):
        result = VERIFY(self.root, self.images)
        self.assertEqual("pass", result["status"], result["errors"])
        self.assertEqual(set(MODULE["KNOWN_IDS"]), {x["id"] for x in result["findings"]})
        self.assertEqual({"removed-vulnerable-component"}, {x["status"] for x in result["findings"]})
        self.assertEqual({"node", "python"}, set(result["images"]))
        self.assertEqual([21, 111], [result["images"][n]["elfFiles"] for n in ("node", "python")])
        for flag in ("buildExecuted", "packagesInstalled", "runtimeValidated", "buildApproved"):
            self.assertFalse(result[flag])

    def test_exact_base_pin_change_is_rejected(self):
        self.images["node"]["manifestDigest"] = "sha256:" + "a" * 64
        self.blocked("selected manifestDigest mismatch")

    def test_unreviewed_extra_image_is_rejected(self):
        self.images["uv"] = copy.deepcopy(self.images["python"])
        self.blocked("exactly the selected node and python")

    def test_registry_metadata_reformatting_is_rejected(self):
        path = "security/evidence/node-amd64-config.json"
        self.write(path, self.read(path))
        self.blocked("exact config digest mismatch")

    def test_raw_apk_database_package_omission_is_rejected(self):
        path = self.root / "security/evidence/node-amd64-apk-installed.txt"
        paragraphs = path.read_bytes().split(b"\n\n")
        path.write_bytes(b"\n\n".join(paragraphs[1:]))
        self.blocked("exact installed APK bytes mismatch")

    def test_reported_apk_package_omission_is_rejected(self):
        base = self.read(BASE)
        base["images"]["python"]["installedApkPackages"].pop()
        self.write(BASE, base)
        self.blocked("installed APK identities differ")

    def test_glibc_compatibility_package_in_report_is_rejected(self):
        base = self.read(BASE)
        base["images"]["node"]["installedApkPackages"][0]["name"] = "gcompat"
        self.write(BASE, base)
        self.blocked("installed APK identities differ")

    def test_elf_omission_with_adjusted_count_is_rejected(self):
        base = self.read(BASE)
        base["images"]["python"]["elfFiles"].pop()
        base["images"]["python"]["elfFileCount"] -= 1
        self.write(BASE, base)
        self.blocked("complete ELF coverage changed")

    def test_glibc_elf_dependency_is_rejected(self):
        base = self.read(BASE)
        base["images"]["node"]["elfFiles"][0]["elf"]["needed"].append("libc.so.6")
        self.write(BASE, base)
        self.blocked("complete ELF coverage changed")

    def test_effective_filesystem_path_omission_is_rejected(self):
        base = self.read(BASE)
        base["images"]["node"]["filesystemPaths"].pop()
        self.write(BASE, base)
        self.blocked("effective filesystem coverage changed")

    def test_compatibility_elf_coverage_omission_is_rejected(self):
        report = self.read(COMPATIBILITY)
        report["images"]["node"]["allELF"].pop()
        self.write(COMPATIBILITY, report)
        self.blocked("compatibility ELF coverage differs")

    def test_native_member_identity_mutation_is_rejected(self):
        report = self.read(COMPATIBILITY)
        report["npmNative"][0]["members"][0]["sha256"] = "b" * 64
        self.write(COMPATIBILITY, report)
        self.blocked("Native npm member/platform capture changed")

    def test_python_wheel_omission_is_rejected(self):
        report = self.read(COMPATIBILITY)
        report["pythonWheels"].pop()
        self.write(COMPATIBILITY, report)
        self.blocked("Python wheel coverage changed")

    def test_gnu_wheel_substitution_is_rejected(self):
        report = self.read(COMPATIBILITY)
        wheel = next(x for x in report["pythonWheels"] if x["name"] == "markupsafe")
        wheel["url"] = wheel["url"].replace("musllinux_1_2", "manylinux_2_17")
        self.write(COMPATIBILITY, report)
        self.blocked("Python wheel member/metadata capture changed")

    def test_native_compatibility_input_edit_is_rejected(self):
        path = self.root / "backend/install_wheels.py"
        path.write_bytes(path.read_bytes() + b"\n# changed source\n")
        self.blocked("Native compatibility input changed: backend/install_wheels.py")

    def test_compatibility_input_omission_is_rejected(self):
        report = self.read(COMPATIBILITY)
        report["inputs"].pop("frontend/pnpm-workspace.yaml")
        self.write(COMPATIBILITY, report)
        self.blocked("Native compatibility source input coverage changed")

    def test_false_runtime_claim_is_rejected(self):
        report = self.read(COMPATIBILITY)
        report["runtimeValidated"] = True
        self.write(COMPATIBILITY, report)
        self.blocked("Native compatibility execution status changed")

    def test_historical_debian_finding_cannot_be_declared_fixed(self):
        report = self.read(HISTORICAL)
        report["findings"][0]["releases"]["bookworm (security)"]["status"] = "fixed"
        self.write(HISTORICAL, report)
        self.blocked("incorrectly marked fixed")

    def test_historical_advisory_omission_is_rejected(self):
        report = self.read(HISTORICAL)
        report["findings"].pop()
        self.write(HISTORICAL, report)
        self.blocked("Historical glibc advisory coverage changed")

    def test_duplicate_json_key_fails_closed(self):
        path = self.root / BASE
        path.write_bytes(path.read_bytes().replace(b'"schemaVersion": 1', b'"schemaVersion": 1, "schemaVersion": 1', 1))
        self.blocked("Duplicate JSON key")

    def test_text_crlf_is_normalized_but_raw_apk_is_not(self):
        path = self.root / "backend/pyproject.toml"
        path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        self.assertEqual("pass", VERIFY(self.root, self.images)["status"])
        path = self.root / "security/evidence/node-amd64-apk-installed.txt"
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
        self.blocked("exact installed APK bytes mismatch")


if __name__ == "__main__":
    unittest.main()
