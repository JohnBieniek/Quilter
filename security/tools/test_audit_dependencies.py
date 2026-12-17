"""Focused regression checks for the security audit boundaries; no network."""
import base64
import csv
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
    def wheel(self, files=None, alter_rows=None, record=True, extra_files=()):
        members = {
            "example/__init__.py": b"# inert source\n",
            "example-1.dist-info/METADATA": b"Name: example\nVersion: 1\n",
            "example-1.dist-info/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\n",
        }
        members.update(files or {})
        record_path = "example-1.dist-info/RECORD"
        rows = []
        for path, data in members.items():
            if path.endswith("/") or path in (record_path + ".jws", record_path + ".p7s"):
                continue
            checksum = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
            rows.append([path, "sha256=" + checksum, str(len(data))])
        rows.append([record_path, "", ""])
        if alter_rows:
            rows = alter_rows(rows)
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as archive:
            for path, data in list(members.items()) + list(extra_files):
                archive.writestr(path, data)
            if record:
                text = io.StringIO()
                csv.writer(text).writerows(rows)
                archive.writestr(record_path, text.getvalue())
        return raw.getvalue()

    def wheel_findings(self, raw):
        return audit["inspect_wheel"](raw, {"name": "example", "version": "1"})["findings"]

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

    def test_tar_path_aliases_cannot_hide_duplicate_files(self):
        for alias in ("package/./file", "package//file"):
            with self.subTest(alias=alias):
                raw = io.BytesIO()
                with tarfile.open(fileobj=raw, mode="w:gz") as archive:
                    for name in ("package/file", alias):
                        info = tarfile.TarInfo(name)
                        info.size = 1
                        archive.addfile(info, io.BytesIO(b"x"))
                findings = audit["inspect_tar"](raw.getvalue())["findings"]
                self.assertTrue(any("Duplicate archive member" in x for x in findings))

    def test_valid_wheel_with_directory_and_legacy_signatures(self):
        raw = self.wheel({
            "example/": b"",
            "example-1.dist-info/RECORD.jws": b"inert legacy signature",
            "example-1.dist-info/RECORD.p7s": b"inert legacy signature",
        })
        self.assertEqual(self.wheel_findings(raw), [])

    def test_wheel_requires_one_record_and_complete_file_coverage(self):
        cases = (
            (self.wheel(record=False), "exactly one RECORD"),
            (self.wheel(extra_files=[("other-1.dist-info/RECORD", b"")]), "exactly one RECORD"),
            (self.wheel(extra_files=[("example/unlisted.py", b"# inert")]), "absent from RECORD"),
            (self.wheel(alter_rows=lambda rows: rows[:-1]), "absent from RECORD"),
        )
        for raw, expected in cases:
            with self.subTest(expected=expected):
                self.assertTrue(any(expected in x for x in self.wheel_findings(raw)))

    def test_wheel_requires_correct_hash_and_size_for_each_payload(self):
        for checksum, size, expected in (
            ("", "15", "missing hash or size"),
            ("sha256=irrelevant", "", "missing hash or size"),
            ("sha1=irrelevant", "15", "Unexpected RECORD hash"),
            ("not-a-hash", "15", "Malformed RECORD hash"),
            ("sha256=irrelevant", "15", "integrity mismatch"),
            ("sha256=irrelevant", "-1", "Invalid RECORD size"),
        ):
            with self.subTest(checksum=checksum, size=size):
                raw = self.wheel(alter_rows=lambda rows: [[rows[0][0], checksum, size], *rows[1:]])
                self.assertTrue(any(expected in x for x in self.wheel_findings(raw)))
        raw = self.wheel(alter_rows=lambda rows: [[rows[0][0], rows[0][1], "999"], *rows[1:]])
        self.assertTrue(any("integrity mismatch" in x for x in self.wheel_findings(raw)))

    def test_wheel_and_record_path_aliases_cannot_hide_duplicates(self):
        for alias in ("example/./__init__.py", "example//__init__.py"):
            with self.subTest(alias=alias):
                raw = self.wheel(extra_files=[(alias, b"# other inert source")])
                self.assertTrue(any("Duplicate wheel path" in x for x in self.wheel_findings(raw)))
                raw = self.wheel(alter_rows=lambda rows: [*rows, [alias, rows[0][1], rows[0][2]]])
                self.assertTrue(any("Duplicate RECORD path" in x for x in self.wheel_findings(raw)))

    def test_wheel_record_self_and_signature_exemptions_are_narrow(self):
        raw = self.wheel(alter_rows=lambda rows: [*rows[:-1], [rows[-1][0], "sha256=bad", "1"]])
        self.assertTrue(any("self-entry must omit" in x for x in self.wheel_findings(raw)))
        raw = self.wheel(
            files={"example-1.dist-info/RECORD.jws": b"inert"},
            alter_rows=lambda rows: [*rows, ["example-1.dist-info/RECORD.jws", "", ""]],
        )
        self.assertTrue(any("must not appear" in x for x in self.wheel_findings(raw)))
        raw = self.wheel(extra_files=[("example/RECORD.jws", b"inert")])
        self.assertTrue(any("absent from RECORD" in x for x in self.wheel_findings(raw)))

    def test_wheel_bytecode_native_and_package_startup_hooks_are_blocked(self):
        for name in (
            "sitecustomize.pyc", "usercustomize.cpython-313-x86_64-linux-gnu.so",
            "example-1.data/purelib/sitecustomize.abi3.so", "usercustomize.pyd",
            "sitecustomize/__init__.py", "usercustomize/__init__.pyc",
            "sitecustomize/__pycache__/__init__.cpython-313.pyc",
        ):
            with self.subTest(name=name):
                raw = self.wheel({name: b"inert bytes, never imported"})
                self.assertTrue(any("Python startup hook" in x for x in self.wheel_findings(raw)))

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
