"""Focused regression checks for the security audit boundaries; no network."""
import hashlib
import io
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
import zipfile

audit = runpy.run_path(str(Path(__file__).with_name("audit_dependencies.py")))

class AuditBoundaries(unittest.TestCase):
    def test_parent_absolute_windows_and_normal_paths(self):
        for path in ("../evil", "package/../../evil", "/tmp/evil", "C:/evil", "package\\evil", "package/\x00bad"):
            self.assertFalse(audit["safe_path"](path), path)
        self.assertTrue(audit["safe_path"]("package/dist/index.js"))

    def test_redirect_cannot_leave_allowed_https_origins(self):
        for url in ("http://registry.npmjs.org/x", "https://evil.example/x",
                    "https://registry.npmjs.org:443/x", "https://user@registry.npmjs.org/x"):
            with self.assertRaises(ValueError):
                audit["check_url"](url)
        audit["check_url"]("https://registry.npmjs.org/react/-/react.tgz")

    def test_hash_mismatch_rejected_without_parsing_or_retention(self):
        globals_ = audit["cached"].__globals__
        old_cache, old_request = globals_["CACHE"], globals_["request"]
        try:
            with tempfile.TemporaryDirectory() as tmp:
                globals_["CACHE"] = Path(tmp)
                globals_["request"] = lambda url: b"untrusted and not an archive"
                with self.assertRaises(ValueError):
                    audit["cached"]("https://registry.npmjs.org/x", "f" * 64, "sha256", ".tgz")
                self.assertEqual(list(Path(tmp).iterdir()), [])
        finally:
            globals_["CACHE"], globals_["request"] = old_cache, old_request

    def test_tar_traversal_links_and_duplicate_paths_are_blocked(self):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w:gz") as archive:
            for name in ("../bad", "package/file", "package/file"):
                info = tarfile.TarInfo(name)
                info.size = 1
                archive.addfile(info, io.BytesIO(b"x"))
            link = tarfile.TarInfo("package/link")
            link.type = tarfile.SYMTYPE
            link.linkname = "/tmp/evil"
            archive.addfile(link)
        findings = audit["inspect_tar"](raw.getvalue())["findings"]
        self.assertTrue(any("Unsafe member path" in x for x in findings))
        self.assertTrue(any("Duplicate archive member" in x for x in findings))
        self.assertTrue(any("Non-file/directory" in x for x in findings))

    def test_wheel_startup_and_record_traversal_are_blocked(self):
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as archive:
            archive.writestr("package.pth", "import malware")
            archive.writestr("sitecustomize.py", "raise Exception()")
            archive.writestr("example-1.dist-info/METADATA", "Name: example\nVersion: 1\n")
            archive.writestr("example-1.dist-info/RECORD", "../evil,,\n")
        findings = audit["inspect_wheel"](raw.getvalue(), {"name": "example", "version": "1"})["findings"]
        self.assertTrue(any("Python startup hook" in x for x in findings))
        self.assertTrue(any("Unsafe RECORD path" in x for x in findings))

if __name__ == "__main__":
    unittest.main()
