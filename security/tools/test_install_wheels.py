"""Boundary tests use synthetic inert wheels only; never create a venv."""
import base64
import csv
import hashlib
import io
from pathlib import Path
import runpy
import stat
import tempfile
import unittest
from unittest import mock
import zipfile

INSTALL = runpy.run_path(str(Path(__file__).resolve().parents[2] / "backend/install_wheels.py"))


def fixture(extra=None, change_rows=None, mode_by_name=None, duplicate=None, metadata=None):
    dist = "synthetic-1.0.dist-info"
    files = {
        "synthetic/__init__.py": b"raise RuntimeError('Synthetic package must never be imported')\n",
        dist + "/METADATA": metadata or b"Metadata-Version: 2.4\nName: synthetic\nVersion: 1.0\n",
        dist + "/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        dist + "/entry_points.txt": b"[console_scripts]\nsynthetic = synthetic:main\n",
    }
    files.update(extra or {})
    rows = [[n, "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b"=").decode(), str(len(b))] for n, b in files.items()]
    rows.append([dist + "/RECORD", "", ""])
    if change_rows:
        change_rows(rows)
    record = io.StringIO(newline="")
    csv.writer(record).writerows(rows)
    files[dist + "/RECORD"] = record.getvalue().encode()
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            member = zipfile.ZipInfo(name)
            member.external_attr = (mode_by_name or {}).get(name, stat.S_IFREG | 0o644) << 16
            archive.writestr(member, data)
        if duplicate:
            archive.writestr(duplicate, files["synthetic/__init__.py"])
    raw = stream.getvalue()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members = archive.infolist()
    item = {"name": "synthetic", "version": "1.0", "filename": "synthetic-1.0-py3-none-any.whl", "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "distInfo": dist, "topLevelPaths": ["synthetic", dist], "tags": ["py3-none-any"], "memberCount": len(members), "expandedBytes": sum(m.file_size for m in members)}
    return raw, item


class WheelInstallerTests(unittest.TestCase):
    def test_valid_wheel_copies_inert_bytes_without_entrypoint_generation(self):
        raw, item = fixture()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            wheels = base / "wheels"
            wheels.mkdir()
            (wheels / item["filename"]).write_bytes(raw)
            target = base / "site-packages"
            target.mkdir()
            files = INSTALL["prepare_install"]({"packages": [item]}, wheels)
            INSTALL["write_files"](files, target)
            self.assertEqual((target / "synthetic/__init__.py").read_bytes(), files["synthetic/__init__.py"])
            self.assertEqual({p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_file()}, set(files))
            self.assertFalse((base / "bin").exists())
            self.assertFalse(any(target.rglob("*.pyc")))

    def test_checksum_rejected_before_zip_parser(self):
        raw, item = fixture()
        item["sha256"] = "f" * 64
        with mock.patch.object(zipfile, "ZipFile", side_effect=AssertionError("Must not parse")):
            with self.assertRaisesRegex(ValueError, "checksum"):
                INSTALL["inspect_wheel"](raw, item)

    def test_archive_and_expansion_bounds(self):
        raw, item = fixture()
        for field in ("size", "memberCount", "expandedBytes"):
            with self.subTest(field=field):
                changed = dict(item)
                changed[field] += 1
                with self.assertRaises(ValueError):
                    INSTALL["inspect_wheel"](raw, changed)

    def test_noncanonical_paths_are_rejected(self):
        for path in ("../escape", "/absolute", "synthetic/../escape", "synthetic//alias", "synthetic/./alias", "synthetic\\alias", "C:/escape", "synthetic/trailing."):
            with self.subTest(path=path):
                raw, item = fixture(extra={path: b"inert"})
                with self.assertRaises(ValueError):
                    INSTALL["inspect_wheel"](raw, item)

    def test_startup_hooks_and_relocation_are_rejected(self):
        for path in ("synthetic/start.pth", "synthetic/python._pth", "synthetic/sitecustomize.py", "synthetic/UserCustomize.pyc", "synthetic.data/purelib/a.py"):
            with self.subTest(path=path):
                raw, item = fixture(extra={path: b"inert"})
                item["topLevelPaths"].append(path.split("/")[0])
                with self.assertRaises(ValueError):
                    INSTALL["inspect_wheel"](raw, item)

    def test_precompiled_bytecode_is_rejected(self):
        for path in ("synthetic/module.pyc", "synthetic/module.pyo", "synthetic/__pycache__/module.cpython-313.PYC"):
            with self.subTest(path=path):
                raw, item = fixture(extra={path: b"inert"})
                with self.assertRaisesRegex(ValueError, "bytecode"):
                    INSTALL["inspect_wheel"](raw, item)

    def test_plan_must_be_a_bounded_regular_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            path.write_bytes(b"{}")
            self.assertEqual(INSTALL["read_plan_bytes"](path), b"{}")
            path.write_bytes(b"x" * (INSTALL["MAX_PLAN_BYTES"] + 1))
            with self.assertRaisesRegex(ValueError, "bounded regular"):
                INSTALL["read_plan_bytes"](path)
            with self.assertRaisesRegex(ValueError, "bounded regular"):
                INSTALL["read_plan_bytes"](Path(directory))

    def test_case_alias_and_symlink_are_rejected(self):
        raw, item = fixture(duplicate="synthetic/__INIT__.py")
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            INSTALL["inspect_wheel"](raw, item)
        raw, item = fixture(mode_by_name={"synthetic/__init__.py": stat.S_IFLNK | 0o777})
        with self.assertRaisesRegex(ValueError, "regular"):
            INSTALL["inspect_wheel"](raw, item)

    def test_record_requires_complete_unique_coverage(self):
        mutations = (
            lambda rows: rows.pop(0),
            lambda rows: rows.append(rows[0]),
            lambda rows: rows.append(["synthetic/missing.py", "sha256=x", "1"]),
            lambda rows: rows[-1].__setitem__(1, "sha256=x"),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                raw, item = fixture(change_rows=mutation)
                with self.assertRaises(ValueError):
                    INSTALL["inspect_wheel"](raw, item)

    def test_record_requires_strong_correct_hash_and_size(self):
        mutations = (
            lambda rows: rows[0].__setitem__(1, ""),
            lambda rows: rows[0].__setitem__(1, "md5=ignored"),
            lambda rows: rows[0].__setitem__(1, "sha256=wrong"),
            lambda rows: rows[0].__setitem__(2, "1"),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                raw, item = fixture(change_rows=mutation)
                with self.assertRaises(ValueError):
                    INSTALL["inspect_wheel"](raw, item)

    def test_identity_tag_and_metadata_directory_must_match(self):
        raw, item = fixture(metadata=b"Name: other\nVersion: 1.0\n")
        with self.assertRaisesRegex(ValueError, "identity"):
            INSTALL["inspect_wheel"](raw, item)
        raw, item = fixture(metadata=b"Name: synthetic\nName: synthetic\nVersion: 1.0\n")
        with self.assertRaisesRegex(ValueError, "identity"):
            INSTALL["inspect_wheel"](raw, item)
        raw, item = fixture()
        item["tags"] = ["cp313-cp313-manylinux_2_17_x86_64"]
        with self.assertRaisesRegex(ValueError, "tags"):
            INSTALL["inspect_wheel"](raw, item)

    def test_all_archives_validate_before_writing(self):
        raw, first = fixture()
        second = dict(first, filename="other.whl", sha256="f" * 64)
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            for item in (first, second):
                (base / item["filename"]).write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "checksum"):
                INSTALL["prepare_install"]({"packages": [first, second]}, base)
            self.assertEqual(len(list(base.iterdir())), 2)

    def test_cross_distribution_collision_and_extra_inputs_fail(self):
        raw, first = fixture()
        second = dict(first, filename="other.whl")
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            for item in (first, second):
                (base / item["filename"]).write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "collide"):
                INSTALL["prepare_install"]({"packages": [first, second]}, base)
            with self.assertRaisesRegex(ValueError, "directory"):
                INSTALL["prepare_install"]({"packages": [first]}, base)

    def test_existing_destination_is_not_modified(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            original = target / "keep"
            original.write_bytes(b"preserve")
            with self.assertRaisesRegex(ValueError, "empty"):
                INSTALL["write_files"]({"new": b"new"}, target)
            self.assertEqual(original.read_bytes(), b"preserve")
            self.assertFalse((target / "new").exists())


if __name__ == "__main__":
    unittest.main()
