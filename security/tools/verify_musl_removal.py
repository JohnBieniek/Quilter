"""Replay the static glibc-removal evidence without builds or code execution.

The immutable OCI descriptors bind the captured layer inspection. The retained
APK database is parsed again; independently pinned coverage hashes prevent
dropping path/ELF records. Full layer archives are intentionally not committed,
so this replay does not independently repeat their original archive parsing.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import stat
import sys

PINS = {
    "node": {
        "manifestDigest": "sha256:315dfd2667ee8871f17e3ff68ceb3712a85c42f50356853103d1d341e7b5fb70",
        "indexDigest": "sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f",
        "configDigest": "sha256:a014356ac290deb1b3b77b4fc574dee9fe24f6dda5edca85aaf6dbaf19d3d5d8",
        "version": "24.24.0", "packageCount": 19, "elfCount": 21, "pathCount": 3505,
        "apkHash": "b9bcfe62df67e8127996b3c7e02aef45abf3c0438bc603e50ca02386a56d09a9",
        "packageHash": "8bf9a6ddc40cd2d2bbb5437d364a811607259102df033e6f651d0c86929dbf05",
        "pathHash": "f8cb36e5081d9fc4b67995985fd0bab8ff09d19007e927436cecb550185c67e7",
        "elfHash": "c59cbfd863a05212fd36e7348184e6afcc70327beaae4397f3ced4250a82368f",
    },
    "python": {
        "manifestDigest": "sha256:8f4d8ec8d5b2dfa4e337d6d8daf296a1f71203635ba2a1986873e3f617ec8391",
        "indexDigest": "sha256:8451adc2cf05f2fb0c76ef80e3a9f9b6866b1d20137f6d39e9dc955c41cb7f56",
        "configDigest": "sha256:1acc583eae14dc672aeab2274861c1283ed5a631556b4417169588d4328a7f7a",
        "version": "3.13.18", "packageCount": 29, "elfCount": 111, "pathCount": 3355,
        "apkHash": "0b73f105bf4e6303dc4d686bf3faf763214ecc9730c7cb38992d9f5c205f3cb7",
        "packageHash": "3adc5bf9266f55c6d648e26ecf81759d17285470a8fd2a3b48d58e26f97667d9",
        "pathHash": "5a3ef30c0bd4dc78fafbf841dfb1950b4d003e8db7f587bb4f691ea4888f6c2a",
        "elfHash": "85bbdcdaeab2f218682fc5ef176fe88e5f25b65b0bcfe0d8fa847ec213950b7e",
    },
}
KNOWN_IDS = ("CVE-2026-146838", "CVE-2026-146837", "CVE-2026-145112")
NATIVE_NAMES = {"@rolldown/binding-linux-x64-musl", "lightningcss-linux-x64-musl"}
PYTHON_NAMES = {"blinker", "click", "flask", "itsdangerous", "jinja2", "markupsafe", "werkzeug"}
NATIVE_COVERAGE = "5bfca557adf9f77a43f59a04afba62b0bf2a547744a719127c74826bd9a94482"
WHEEL_COVERAGE = "682fd1de70123ec07ecf071ad7a55fa9df5be8960a92565048d73c7b9c998c15"
COMPATIBILITY_INPUTS = {
    "backend/install_wheels.py", "backend/pyproject.toml", "backend/uv.lock", "backend/wheel-install-plan.json",
    "frontend/package-lock.json", "frontend/package.json", "frontend/pnpm-lock.yaml", "frontend/pnpm-workspace.yaml",
    "security/evidence/dependency-audit.json", "security/evidence/frontend-lock-verification.json", "security/evidence/reviewed-installer.json",
}
HASH = re.compile(r"[a-f0-9]{64}")
RAW_SUFFIXES = ("-InRelease", "-dpkg-status.txt", "-apk-installed.txt", "-amd64-manifest.json", "-amd64-config.json", "-index.json")
GLIBC_NAMES = {"glibc", "libc6", "libc-bin", "gcompat", "libc6-compat", "glibc-bin", "glibc-i18n"}


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key: " + key)
        result[key] = value
    return result


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _read(root, relative, inputs, as_json=True):
    path = root / relative
    for part in (path, *path.parents):
        info = part.lstat()
        _require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
                 "Evidence path contains a link/reparse point: " + relative)
        if part == root:
            break
    _require(path.is_file() and path.stat().st_size <= 16 * 1024 * 1024, "Evidence is not a bounded regular file: " + relative)
    raw = path.read_bytes()
    exact = relative.startswith("security/evidence/") and relative.endswith(RAW_SUFFIXES)
    inputs[relative] = {"sha256": sha256(raw if exact else raw.replace(b"\r\n", b"\n")),
                        "hashMode": "raw" if exact else "normalize-crlf-to-lf"}
    return (raw, json.loads(raw, object_pairs_hook=_unique)) if as_json else raw


def parse_apk_database(raw):
    """Parse complete installed identities, ignoring repeated file-list fields."""
    result = []
    for paragraph in raw.decode("utf-8").strip().split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if len(line) > 1 and line[1] == ":" and line[0] in "PVoADpC":
                _require(line[0] not in fields, "Duplicate installed APK identity field")
                fields[line[0]] = line[2:]
        _require(all(fields.get(k) for k in "PVAC"), "Incomplete installed APK identity")
        result.append({"name": fields["P"], "version": fields["V"], "origin": fields.get("o"),
                       "architecture": fields["A"], "depends": fields.get("D", ""),
                       "provides": fields.get("p", ""), "checksum": fields["C"]})
    _require(len({x["name"] for x in result}) == len(result), "Duplicate installed APK package")
    return sorted(result, key=lambda x: x["name"])


def _glibc_path(path):
    name = path.rsplit("/", 1)[-1].lower()
    return ("ld-linux" in name or name.startswith("ld64.so") or name in
            {"libc.so.6", "libm.so.6", "libpthread.so.0", "libdl.so.2", "librt.so.1", "libresolv.so.2", "libutil.so.1", "libanl.so.1"}
            or name.startswith(("libnss_", "libc-", "ld-2.")))


def _elf_records(records, label, paths=None, layers=None):
    _require(isinstance(records, list), label + ": missing ELF records")
    seen = set()
    for record in records:
        path = record["path"]
        _require(isinstance(path, str) and path not in seen and not path.startswith("/") and ".." not in path.split("/"), label + ": duplicate/unsafe ELF path")
        seen.add(path)
        _require(HASH.fullmatch(record["sha256"]) and type(record["size"]) is int and record["size"] > 0, label + ": incomplete ELF identity")
        if paths is not None:
            _require(path in paths, label + ": ELF missing from effective filesystem")
        if layers is not None:
            _require(record.get("layer") in layers, label + ": ELF layer not selected")
        elf = record["elf"]
        _require(elf["class"] == "ELF64" and elf["machine"] == 62, label + ": unexpected ELF architecture")
        _require(elf.get("interpreter") in (None, "/lib/ld-musl-x86_64.so.1"), label + ": unexpected ELF interpreter")
        _require(isinstance(elf.get("needed"), list) and all(isinstance(x, str) for x in elf["needed"]), label + ": invalid ELF dependencies")
        _require(not any(_glibc_path(x) for x in [path, *elf["needed"], elf.get("soname") or ""]), label + ": glibc library/loader dependency")


def _image(root, name, reviewed, base, inputs):
    pin = PINS[name]
    for key in ("manifestDigest", "indexDigest"):
        _require(reviewed.get(key) == pin[key] == base.get(key), name + ": selected " + key + " mismatch")
    _require(reviewed.get("platform") == "linux/amd64" and reviewed.get("version") == pin["version"], name + ": selected runtime/platform mismatch")
    prefix = "security/evidence/" + name
    index_raw, index = _read(root, prefix + "-index.json", inputs)
    manifest_raw, manifest = _read(root, prefix + "-amd64-manifest.json", inputs)
    config_raw, config = _read(root, prefix + "-amd64-config.json", inputs)
    inventory_raw, inventory = _read(root, prefix + "-amd64-verified-inventory.json", inputs)
    for kind, raw in (("index", index_raw), ("manifest", manifest_raw), ("config", config_raw)):
        _require("sha256:" + sha256(raw) == pin[kind + "Digest"], name + ": exact " + kind + " digest mismatch")
    descriptors = [x for x in index["manifests"] if x.get("digest") == pin["manifestDigest"] and x.get("platform", {}).get("os") == "linux" and x.get("platform", {}).get("architecture") == "amd64"]
    _require(len(descriptors) == 1 and descriptors[0]["size"] == len(manifest_raw), name + ": index selection mismatch")
    _require(manifest["config"]["digest"] == pin["configDigest"] and manifest["config"]["size"] == len(config_raw), name + ": manifest config descriptor mismatch")
    _require(base.get("configDigest") == pin["configDigest"] and base.get("config") == config["config"], name + ": base config differs")
    _require((config["os"], config["architecture"]) == ("linux", "amd64") and not config["config"].get("OnBuild"), name + ": inherited config/platform surprise")
    version_key = "NODE_VERSION=" if name == "node" else "PYTHON_VERSION="
    _require([x[len(version_key):] for x in config["config"]["Env"] if x.startswith(version_key)] == [pin["version"]], name + ": runtime version mismatch")
    _require(base["inventorySha256"] == sha256(inventory_raw), name + ": recorded inventory digest mismatch")
    image_ref = "library/" + name + "@" + pin["manifestDigest"]
    _require(inventory["image"] == base["image"] == image_ref, name + ": inventory image mismatch")
    _require(inventory["runtime"] == base["runtime"] and inventory["runtime"]["version"] == pin["version"], name + ": runtime inventory mismatch")
    layers = inventory["layers"]
    _require(layers == base["layers"] and [(x["digest"], x["size"]) for x in layers] == [(x["digest"], x["size"]) for x in manifest["layers"]], name + ": layer coverage mismatch")
    _require([x["diffId"] for x in layers] == config["rootfs"]["diff_ids"] and all(x["sha256Verified"] is True and x["diffIdVerified"] is True for x in layers), name + ": layer inspection incomplete")
    raw_db = _read(root, prefix + "-amd64-apk-installed.txt", inputs, False)
    _require(sha256(raw_db) == pin["apkHash"], name + ": exact installed APK bytes mismatch")
    db = base["apkDatabase"]
    _require(db == inventory["apkDatabase"] and db["file"] == name + "-amd64-apk-installed.txt" and db["sha256"] == pin["apkHash"] and db["size"] == len(raw_db) and db["archivePath"] == "lib/apk/db/installed", name + ": APK database binding mismatch")
    packages = parse_apk_database(raw_db)
    _require(packages == base["installedApkPackages"] == inventory["installedApkPackages"], name + ": installed APK identities differ")
    _require(len(packages) == pin["packageCount"] and canonical(packages) == pin["packageHash"], name + ": installed APK coverage changed")
    _require([x["version"] for x in packages if x["name"] == "musl"] == ["1.2.6-r7"], name + ": musl identity mismatch")
    _require(not any(x["name"] in GLIBC_NAMES or x["origin"] in GLIBC_NAMES for x in packages), name + ": prohibited glibc/compatibility package")
    _require(base["alpineRelease"] == inventory["alpineRelease"] == "3.25.1", name + ": Alpine release mismatch")
    paths = base["filesystemPaths"]
    _require(paths == sorted(set(paths)) and len(paths) == pin["pathCount"] and canonical(paths) == pin["pathHash"], name + ": effective filesystem coverage changed")
    _require(not any(_glibc_path(path) for path in paths), name + ": glibc filesystem path")
    _require(base["libcPaths"] == ["lib/ld-musl-x86_64.so.1", "lib/libc.musl-x86_64.so.1"], name + ": libc path set changed")
    records = base["elfFiles"]
    _require(len(records) == base["elfFileCount"] == pin["elfCount"] and canonical(records) == pin["elfHash"], name + ": complete ELF coverage changed")
    _elf_records(records, name, set(paths), {x["digest"] for x in layers})
    _require(base.get("glibcPackageNames") == [] and base.get("glibcElfDependencies") == [] and base.get("findings") == [], name + ": contradictory base findings")
    return {"manifestDigest": pin["manifestDigest"], "runtimeVersion": pin["version"], "muslVersion": "1.2.6-r7", "installedPackages": len(packages), "filesystemPaths": len(paths), "elfFiles": len(records), "glibcPresent": False}


def _compatibility(root, base, inputs):
    _, report = _read(root, "security/evidence/alpine-runtime-compatibility.json", inputs)
    _, audit = _read(root, "security/evidence/dependency-audit.json", inputs)
    _, lock = _read(root, "frontend/package-lock.json", inputs)
    _require(report.get("schemaVersion") == 1 and report.get("status") == "static-compatibility-pass", "Native compatibility report is not a scoped static pass")
    _require(all(report.get(x) is False for x in ("buildExecuted", "packagesInstalled", "runtimeValidated")), "Native compatibility execution status changed")
    _require(set(report["inputs"]) == COMPATIBILITY_INPUTS, "Native compatibility source input coverage changed")
    for relative, recorded in report["inputs"].items():
        raw = _read(root, relative, inputs, False)
        _require(sha256(raw.replace(b"\r\n", b"\n")) == recorded["normalizedSha256"], "Native compatibility input changed: " + relative)
    _require(set(report["images"]) == set(PINS), "Compatibility must cover exactly the active two images")
    for name, pin in PINS.items():
        image = report["images"][name]
        _require(image["manifestSha256"].removeprefix("sha256:") == pin["manifestDigest"][7:] and image["configSha256"].removeprefix("sha256:") == pin["configDigest"][7:], name + ": compatibility image identity mismatch")
        _require(image["allELF"] == base["images"][name]["elfFiles"], name + ": compatibility ELF coverage differs")
    natives = report["npmNative"]
    _require(len(natives) == 2 and {x["name"] for x in natives} == NATIVE_NAMES, "Native npm musl coverage changed")
    _require(canonical(natives) == NATIVE_COVERAGE, "Native npm member/platform capture changed")
    for record in natives:
        matches = [x for x in audit["npm"] if (x["name"], x["version"], x["url"], x["sha256"], x["integrity"]) == (record["name"], record["version"], record["url"], record["archiveSha256"], record["integrity"])]
        _require(len(matches) == 1 and matches[0]["status"] == "pass", "Native npm archive differs from reviewed dependency bytes")
        package = lock["packages"]["node_modules/" + record["name"]]
        _require((package["version"], package["resolved"], package["integrity"], package["libc"], package["cpu"], package["os"]) == (record["version"], record["url"], record["integrity"], ["musl"], ["x64"], ["linux"]), "Native npm package-lock platform differs")
        _require(len(record["members"]) == 1, "Native npm ELF coverage changed")
        _elf_records(record["members"], record["name"])
    wheels = report["pythonWheels"]
    _require(len(wheels) == 7 and {x["name"].lower() for x in wheels} == PYTHON_NAMES, "Python wheel coverage changed")
    _require(canonical(wheels) == WHEEL_COVERAGE, "Python wheel member/metadata capture changed")
    for record in wheels:
        matches = [a for p in audit["python"] if p["name"] == record["name"].lower() and p["version"] == record["version"] for a in p["artifacts"] if (a["url"], a["sha256"], a["size"]) == (record["url"], record["sha256"], record["size"])]
        _require(len(matches) == 1 and matches[0]["status"] == "pass", "Python wheel differs from reviewed dependency bytes")
        _require(record["url"].endswith(".whl"), "Python source distribution is not allowed")
        members = [x for x in record["members"] if "elf" in x]
        if record["name"].lower() == "markupsafe":
            _require("cp313-cp313-musllinux_1_2_x86_64.whl" in record["url"] and len(members) == 1, "MarkupSafe musl wheel/ELF coverage mismatch")
        else:
            _require(record["url"].endswith("py3-none-any.whl") and members == [], "Unexpected native Python wheel")
        _elf_records(members, record["name"])
    return {"npmNativeArchives": len(natives), "pythonWheels": len(wheels)}


def verify(root, images=None):
    """Return a scoped removal result; read retained evidence only, never write."""
    root = Path(root).resolve()
    result = {"schema": 1, "status": "blocked", "errors": [], "images": {}, "inputs": {}, "findings": [],
              "buildExecuted": False, "packagesInstalled": False, "runtimeValidated": False,
              "buildApproved": False, "scope": "Static proof that the selected Alpine base and reviewed native dependency plan exclude glibc; no resulting application image was built or validated.",
              "limits": ["Layer inspection was captured from hash-verified archives; replay checks retained raw metadata/database and pinned complete path/ELF coverage, not uncommitted layer bytes.", "Removing glibc addresses only the three mapped glibc findings; other component, source, patch-plan and installer reviews are separate gates."]}
    try:
        if images is None:
            _, reviewed = _read(root, "security/evidence/reviewed-images.json", result["inputs"])
            images = reviewed["images"]
        elif isinstance(images, dict) and "images" in images:
            images = images["images"]
        _require(isinstance(images, dict) and set(images) == set(PINS), "Expected exactly the selected node and python images")
        _, base = _read(root, "security/evidence/alpine-base-review.json", result["inputs"])
        _require(base.get("schemaVersion") == 1 and base.get("status") == "static-base-review-pass" and set(base["images"]) == set(PINS), "Base capture scope/status changed")
        _require(all(base.get(x) is False for x in ("buildApproved", "patchesApplied", "runtimeValidated", "buildExecuted", "imageExecuted")), "Base capture execution status changed")
        for name in PINS:
            result["images"][name] = _image(root, name, images[name], base["images"][name], result["inputs"])
        result["nativeCompatibility"] = _compatibility(root, base, result["inputs"])
        _, historical = _read(root, "security/evidence/debian-residual-advisories.json", result["inputs"])
        _require(historical.get("status") == "blocked" and historical.get("buildApproved") is False and historical.get("patchesApplied") is False and historical.get("runtimeValidated") is False, "Historical Debian vulnerability evidence must stay blocked/unapplied")
        rows = historical["findings"]
        _require(len(rows) == 3 and {x["id"] for x in rows} == set(KNOWN_IDS), "Historical glibc advisory coverage changed")
        for advisory in KNOWN_IDS:
            row = next(x for x in rows if x["id"] == advisory)
            _require(row["status"] == "unresolved" and row["source"] == "https://security-tracker.debian.org/tracker/" + advisory, "Historical advisory status/source changed")
            _require(all(x["sourcePackage"] == "glibc" and x["status"] == "vulnerable" for x in row["releases"].values()), "Historical Debian vulnerabilities were incorrectly marked fixed")
            _require(row["releases"]["bookworm (security)"]["version"] == "2.36-9+deb12u15" and row["releases"]["trixie (security)"]["version"] == "2.41-12+deb13u6", "Historical Debian target versions changed")
            result["findings"].append({"id": advisory, "component": "glibc", "status": "removed-vulnerable-component", "images": list(PINS), "historicalEvidence": "debian-residual-advisories.json", "resolution": "Both selected immutable Alpine bases contain musl and exclude glibc; the reviewed native dependencies use musl or pure Python. Debian remains vulnerable. This records a source-plan change, not a built-image result."})
        result["status"] = "pass"
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
        result["errors"].append(str(exc))
    return result


if __name__ == "__main__":
    outcome = verify(Path(__file__).resolve().parents[2])
    print(json.dumps(outcome, indent=2))
    sys.exit(0 if outcome["status"] == "pass" else 1)
