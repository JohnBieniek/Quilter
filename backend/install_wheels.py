"""Install only the reviewed wheel plan, offline, without importing package code.

This deliberately supports only these wheels' flat site-packages layout. It is
not a resolver or a general wheel installer: scripts, .data relocation, startup
hooks, bytecode compilation, and entry-point generation are unsupported.
"""
import base64
import csv
from email.parser import BytesParser
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import zipfile

PLAN_SHA256 = "adf3a303b4012ea10246e5b4485c9ade03e8c187c0ad1201780ca0fa053bd0a5"
PLAN_PATH = Path("/opt/wheel-install-plan.json")
WHEEL_DIRECTORY = Path("/tmp/python-wheels")
SITE_PACKAGES = Path("/opt/venv/lib/python3.13/site-packages")
MAX_ARCHIVE_BYTES = 8 * 1024 * 1024
MAX_EXPANDED_BYTES = 16 * 1024 * 1024
MAX_MEMBERS = 256
MAX_PLAN_BYTES = 64 * 1024


def reject(message):
    raise ValueError(message)


def safe_name(name, directory=False):
    if not isinstance(name, str) or not name or any(c in name for c in ("\\", "\0", ":")):
        reject("Invalid wheel member path")
    value = name[:-1] if directory and name.endswith("/") else name
    parts = value.split("/")
    if any(not part or part in (".", "..") or part.endswith((".", " ")) for part in parts):
        reject("Noncanonical wheel member path")
    lowered = [p.casefold() for p in parts]
    if any(p.endswith((".pyc", ".pyo")) for p in lowered):
        reject("Precompiled Python bytecode is unsupported")
    if any(p.endswith((".data", ".pth", "._pth")) for p in lowered):
        reject("Wheel relocation or startup path is unsupported")
    if any(p.split(".")[0] in ("sitecustomize", "usercustomize") for p in lowered):
        reject("Python startup module is unsupported")
    return value


def metadata_identity(data, item):
    parsed = BytesParser().parsebytes(data)
    for key, expected in (("Name", item["name"]), ("Version", item["version"])):
        values = parsed.get_all(key, [])
        if len(values) != 1:
            reject("Missing or repeated wheel identity")
        actual = values[0]
        if key == "Name":
            actual = re.sub(r"[-_.]+", "-", actual).lower()
            expected = re.sub(r"[-_.]+", "-", expected).lower()
        if actual != expected:
            reject("Wheel metadata identity mismatch")


def inspect_wheel(raw, item):
    """Verify the entire archive before returning inert file bytes for writing."""
    if len(raw) != item["size"] or len(raw) > MAX_ARCHIVE_BYTES:
        reject("Wheel archive size mismatch")
    if hashlib.sha256(raw).hexdigest() != item["sha256"]:
        reject("Wheel archive checksum mismatch")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members = archive.infolist()
        if len(members) != item["memberCount"] or len(members) > MAX_MEMBERS:
            reject("Wheel member count mismatch")
        expanded = sum(member.file_size for member in members)
        if expanded != item["expandedBytes"] or expanded > MAX_EXPANDED_BYTES:
            reject("Wheel expanded size mismatch")
        files, aliases = {}, set()
        for member in members:
            if member.orig_filename != member.filename:
                reject("Wheel member contains a truncated path")
            is_dir = member.is_dir()
            name = safe_name(member.filename, is_dir)
            alias = name.casefold()
            if alias in aliases:
                reject("Duplicate wheel member path")
            aliases.add(alias)
            if name.split("/")[0] not in item["topLevelPaths"]:
                reject("Unexpected wheel top-level path")
            mode = member.external_attr >> 16
            kind = stat.S_IFMT(mode)
            if kind not in (0, stat.S_IFDIR if is_dir else stat.S_IFREG):
                reject("Wheel member is not a regular file or directory")
            if member.flag_bits & 1 or member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                reject("Unsupported wheel compression or encryption")
            if is_dir:
                if member.file_size:
                    reject("Nonempty wheel directory member")
                continue
            if member.file_size > MAX_ARCHIVE_BYTES:
                reject("Wheel file exceeds limit")
            files[name] = archive.read(member)
    for name in files:
        parts = name.split("/")
        if any("/".join(parts[:i]) in files for i in range(1, len(parts))):
            reject("Wheel file shadows a directory")
    dist = item["distInfo"]
    if not {dist + "/METADATA", dist + "/WHEEL", dist + "/RECORD"}.issubset(files):
        reject("Wheel is missing mandatory metadata")
    if {n.split("/")[0] for n in files if n.split("/")[0].endswith(".dist-info")} != {dist}:
        reject("Unexpected distribution metadata directory")
    metadata_identity(files[dist + "/METADATA"], item)
    wheel = BytesParser().parsebytes(files[dist + "/WHEEL"])
    if wheel.get_all("Wheel-Version") != ["1.0"] or sorted(wheel.get_all("Tag", [])) != sorted(item["tags"]):
        reject("Unsupported wheel version or target tags")
    if wheel.get_all("Root-Is-Purelib") not in (["true"], ["false"]):
        reject("Invalid wheel root scheme")
    record_name = dist + "/RECORD"
    rows = list(csv.reader(io.StringIO(files[record_name].decode("utf-8"), newline="")))
    records = {}
    for row in rows:
        if len(row) != 3:
            reject("Malformed wheel RECORD row")
        name, digest, size = row
        safe_name(name)
        if name in records or name not in files:
            reject("Duplicate or nonexistent wheel RECORD path")
        records[name] = (digest, size)
        if name == record_name:
            if digest or size:
                reject("Wheel RECORD must leave its own hash and size empty")
            continue
        algorithm, separator, encoded = digest.partition("=")
        if not separator or algorithm not in ("sha256", "sha384", "sha512"):
            reject("Missing or weak wheel RECORD digest")
        expected = base64.urlsafe_b64encode(hashlib.new(algorithm, files[name]).digest()).rstrip(b"=").decode()
        if encoded != expected or size != str(len(files[name])):
            reject("Wheel RECORD content mismatch")
    if set(records) != set(files):
        reject("Wheel RECORD does not cover every file")
    return files


def no_symlink_path(path):
    absolute = path.absolute()
    for part in (absolute, *absolute.parents):
        if part.is_symlink():
            reject("Symlink in installation input or destination path")
    return absolute


def prepare_install(plan, wheel_directory):
    """Validate all inputs before any destination files can be created."""
    files, aliases = {}, set()
    wheel_directory = no_symlink_path(wheel_directory)
    expected_files = {p["filename"] for p in plan["packages"]}
    if len(expected_files) != len(plan["packages"]):
        reject("Duplicate planned wheel")
    if {p.name for p in wheel_directory.iterdir()} != expected_files:
        reject("Wheel input directory differs from fixed plan")
    for item in plan["packages"]:
        if safe_name(item["filename"]) != Path(item["filename"]).name:
            reject("Wheel filename must be a basename")
        path = no_symlink_path(wheel_directory / item["filename"])
        if not path.is_file() or path.stat().st_size > MAX_ARCHIVE_BYTES:
            reject("Wheel input must be a bounded regular file")
        for name, data in inspect_wheel(path.read_bytes(), item).items():
            alias = name.casefold()
            if alias in aliases:
                reject("Distributions collide in site-packages")
            aliases.add(alias)
            files[name] = data
    for name in files:
        parts = name.casefold().split("/")
        if any("/".join(parts[:i]) in aliases for i in range(1, len(parts))):
            reject("Distributions contain a file-directory collision")
    return files


def write_files(files, destination):
    destination = no_symlink_path(destination)
    if not destination.is_dir() or any(destination.iterdir()):
        reject("Destination must be an existing empty site-packages directory")
    # Only reviewed files are written. No package imports, scripts, entry-point
    # generation, bytecode compilation, network, or subprocess calls occur.
    for name, data in sorted(files.items()):
        safe_name(name)
        path = destination.joinpath(*name.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        no_symlink_path(path)
        if destination not in path.resolve().parents:
            reject("Wheel write escaped destination")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        descriptor = os.open(path, flags, 0o644)
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)


def main():
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 13) or sys.platform != "linux" or os.uname().machine != "x86_64":
        reject("Installer supports only the reviewed CPython 3.13 Linux amd64 image")
    raw = read_plan_bytes(PLAN_PATH)
    if hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() != PLAN_SHA256:
        reject("Wheel plan checksum mismatch")
    plan = json.loads(raw)
    if plan["schemaVersion"] != 1 or plan["wheelDirectory"] != str(WHEEL_DIRECTORY) or plan["sitePackages"] != str(SITE_PACKAGES):
        reject("Unexpected production installation layout")
    files = prepare_install(plan, WHEEL_DIRECTORY)
    write_files(files, SITE_PACKAGES)
    print("Installed reviewed wheel files; no package code or hooks executed.")


def read_plan_bytes(path):
    no_symlink_path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_PLAN_BYTES:
        reject("Wheel plan must be a bounded regular file")
    with path.open("rb") as source:
        raw = source.read(MAX_PLAN_BYTES + 1)
    if len(raw) > MAX_PLAN_BYTES:
        reject("Wheel plan exceeds size limit")
    return raw


if __name__ == "__main__":
    main()
