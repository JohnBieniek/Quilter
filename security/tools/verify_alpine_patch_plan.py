"""Replay the bounded Alpine patch review using only Python's standard library.

No network, subprocess, installation, script execution, or application imports.
RSA/SHA1 follows Alpine's signed APK v2 format; exact SHA256 pins additionally
bind the acquired archives. Payload bytes remain in quarantine, so replay of
their file-level inspection is explicitly limited to retained capture evidence.
"""
from __future__ import annotations

import base64
import datetime as dt
import fnmatch
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import tarfile
import zlib

ROOT = Path(__file__).resolve().parents[2]
BASE_URL = "https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/"
KEY_NAME = "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub"
KEY_SHA256 = "207e4696d3c05f7cb05966aee557307151f1f00217af4143c1bcaf33b8df733f"
INDEX_SHA256 = "459af16c23bc7645c928ebdda86760dceb659a9eb7666874735ed6b547d59f01"
EXPECTED = {
    "busybox": ("1.38.0-r13", 510490, "c052b732278c0ddae64ae49c1e1c0c0243a2657402a3dbd2028d6e75f24b1c8b", "4e07635801c5a246da03467ae495a353fa5d93b373212fbc2e0918b75d3f0371", "6699de5d72aac4f06a2d39a464f50d0f67597a1566451f7b561976927a77c1a3"),
    "busybox-binsh": ("1.38.0-r13", 1569, "dff14c9e59422138bc9317b8a6eedaf23aae8ed05b82b02a7d3a1dbf12cad7a4", "1374cc75f5227d2af4c10b5e439863088673575a2c37985a08f8a6c119db2e36", "5d3db9fdc2d15045c776be18493d45ef6a21f123b0af7881b163b933b82d0c86"),
    "ssl_client": ("1.38.0-r13", 4684, "5933ae84f4ad0d1e60752ff39a8016e4a649f0e6817f3cb712f82234a7e97b0f", "fa53fc1690369e74db17e4c0494f0565b5fbfe233bf0f9dfaf635b18dc0dd6e8", "6edf2aca8c5920f8b2fec6816f935ae49d7089c38c127517ef285f2c012ff33e"),
    "sqlite-libs": ("3.54.1-r1", 891637, "043c7afb6f3397f4d21f11cb5ddcd00de36a9b2d82477c73dee37b46b9bad236", "763ef0f45324d13bf5c5d475575ee34da6abee9e5183520016dbbcd65d9b4dd7", "77cdbdd0f6a2dbace29b6603a30e3295b635298dc9ea8628440b5e3ce278af29"),
}
IMAGE_PACKAGES = {"node": ["busybox", "busybox-binsh", "ssl_client"], "python": list(EXPECTED)}
IMAGE_DIGESTS = {"node": "sha256:315dfd2667ee8871f17e3ff68ceb3712a85c42f50356853103d1d341e7b5fb70", "python": "sha256:8f4d8ec8d5b2dfa4e337d6d8daf296a1f71203635ba2a1986873e3f617ec8391"}
DATABASE_SHA256 = {"node": "b9bcfe62df67e8127996b3c7e02aef45abf3c0438bc603e50ca02386a56d09a9", "python": "0b73f105bf4e6303dc4d686bf3faf763214ecc9730c7cb38992d9f5c205f3cb7"}
BASE_FILES_SHA256 = {"node": "4bdb6bd3861c883f5ca925efe2e1d678f2e59ac3f9030e1e00795f5a9e75b2c3", "python": "2d13ce0c2f711b3afa56a07c51cba43c7a215c046ecb1c8fc9c772842469e330"}
SCRIPT_HASHES = {".post-install": "13c120a1c714ecafa7fe1fc748406a89dfffc549118ebce324b53d4bbb4ba75f", ".post-upgrade": "3cf0a22d2d6c6ed34be6b77ed3973b7c0b7434525744026c0159f5a76f827f49", ".trigger": "c7840b111dd82669de2074ea3c7e345c063928db2bbff650a81289777b3ff98f"}
PAYLOAD_METADATA_HASHES = {"busybox": "a4488246518e9c09bf75fe113b2d81c8fc42229f57674056ec77c761a5472870", "busybox-binsh": "2071053571df059a4a9be90ef0cf46be8da1af7d1e288d02edd020fa577c6c17", "ssl_client": "87454e09150c3f04051e99e93e517c1e36ad6f75084948801d25548cad430c02", "sqlite-libs": "503bf63f89f8e6650a09bf67d9699469251d575399b4000b9706f5df523c8c94"}
FALSE_FLAGS = ("patchesApplied", "runtimeValidated", "buildExecuted", "commandsExecuted")
SECDB_HASHES = {"main": "5213c355b721c501efde65505e52a34fda1b8b1df383fae49d81f3ae722e3d42", "community": "94ac18ae65ce3022fe928174565d05040086eb18656090cb649875e6dda534d0"}
OSV_RESPONSE_SHA256 = "8667824825d24dcc52da80d69457b798d1c66d958d4f6b8f711f5879e87784ce"
POSITIVE_CONTROLS = {("busybox", "1.38.0-r9"): {"ALPINE-CVE-2025-60876", "ALPINE-CVE-2026-124747", "ALPINE-CVE-2026-38753", "ALPINE-CVE-2026-38755"}, ("sqlite", "3.54.1-r0"): {"ALPINE-CVE-2026-119586"}}
OS_EVIDENCE_FILES = ("alpine-v3.25-main-security.json", "alpine-v3.25-community-security.json", "alpine-osv-queries.json", "alpine-osv-advisories.json", "alpine-os-advisories.json")


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key: " + key)
            result[key] = value
        return result
    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)


def split_gzip(raw, expected=None, maximum=16 * 1024 * 1024):
    """Return exact compressed streams and bounded data, rejecting trailers."""
    result = []
    while raw:
        if not raw.startswith(b"\x1f\x8b") or len(result) >= 3:
            raise ValueError("Unexpected gzip member or trailer")
        decoder = zlib.decompressobj(31)
        content = decoder.decompress(raw, maximum + 1)
        if len(content) > maximum or not decoder.eof or decoder.unconsumed_tail:
            raise ValueError("Truncated or oversized gzip member")
        consumed = len(raw) - len(decoder.unused_data)
        result.append((raw[:consumed], content))
        raw = decoder.unused_data
    if expected is not None and len(result) != expected:
        raise ValueError("Unexpected gzip member count")
    return result


def tar_members(raw):
    """Read inert regular files, directories, and bounded relative symlinks."""
    result = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            name = member.name.rstrip("/")
            parts = PurePosixPath(name).parts
            if not name or name.startswith("/") or "\\" in name or any(p in ("", ".", "..") for p in name.split("/")) or name in result:
                raise ValueError("Unsafe or duplicate archive member: " + name)
            if member.uid != 0 or member.gid != 0 or member.mode & 0o6000:
                raise ValueError("Unexpected privileged archive member: " + name)
            record = {"path": name, "size": member.size, "mode": member.mode, "type": "directory"}
            if member.isfile():
                if member.size > 8 * 1024 * 1024:
                    raise ValueError("Oversized archive file")
                data = archive.extractfile(member).read()
                record.update(type="file", sha256=sha256(data), data=data)
                for field, value in member.pax_headers.items():
                    if field.startswith("APK-TOOLS.checksum."):
                        algorithm = field.rsplit(".", 1)[1]
                        if algorithm not in ("SHA1", "SHA256") or hashlib.new(algorithm.lower(), data).hexdigest() != value:
                            raise ValueError("Invalid APK per-file digest")
            elif member.issym():
                link = member.linkname
                if not link or "\\" in link or ".." in PurePosixPath(link).parts:
                    raise ValueError("Unsafe payload symlink")
                record.update(type="symlink", target=link)
            elif not member.isdir():
                raise ValueError("Unsupported archive member type")
            result[name] = record
    return result


def der_value(raw, offset, expected):
    if offset + 2 > len(raw) or raw[offset] != expected:
        raise ValueError("Invalid public-key DER tag")
    offset += 1
    size = raw[offset]
    offset += 1
    if size & 128:
        width = size & 127
        if width < 1 or width > 4 or offset + width > len(raw) or raw[offset] == 0:
            raise ValueError("Invalid DER length")
        size = int.from_bytes(raw[offset:offset + width], "big")
        offset += width
        if size < 128:
            raise ValueError("Noncanonical DER length")
    end = offset + size
    if end > len(raw):
        raise ValueError("Truncated DER value")
    return raw[offset:end], end


def rsa_public_key(pem):
    lines = pem.strip().splitlines()
    if lines[0] != "-----BEGIN PUBLIC KEY-----" or lines[-1] != "-----END PUBLIC KEY-----":
        raise ValueError("Unsupported public key")
    raw = base64.b64decode("".join(lines[1:-1]), validate=True)
    seq, end = der_value(raw, 0, 48)
    if end != len(raw):
        raise ValueError("Trailing key data")
    algorithm, pos = der_value(seq, 0, 48)
    if algorithm != bytes.fromhex("06092a864886f70d0101010500"):
        raise ValueError("Non-RSA key algorithm")
    bits, end = der_value(seq, pos, 3)
    if end != len(seq) or bits[:1] != b"\0":
        raise ValueError("Invalid RSA bit string")
    integers, end = der_value(bits, 1, 48)
    if end != len(bits):
        raise ValueError("Trailing RSA key")
    modulus, pos = der_value(integers, 0, 2)
    exponent, end = der_value(integers, pos, 2)
    if end != len(integers) or not modulus or not exponent or modulus[0] & 128 or exponent[0] & 128:
        raise ValueError("Invalid RSA integers")
    n, e = int.from_bytes(modulus, "big"), int.from_bytes(exponent, "big")
    if n.bit_length() < 2048 or e != 65537:
        raise ValueError("Unsupported RSA key parameters")
    return n, e


def verify_rsa_sha1(data, signature, pem):
    """Strict PKCS#1 v1.5 verification, never signature generation."""
    n, e = rsa_public_key(pem)
    width = (n.bit_length() + 7) // 8
    value = int.from_bytes(signature, "big")
    if len(signature) != width or value >= n:
        raise ValueError("Invalid RSA signature size")
    digest_info = bytes.fromhex("3021300906052b0e03021a05000414") + hashlib.sha1(data).digest()
    expected = b"\0\1" + b"\xff" * (width - len(digest_info) - 3) + b"\0" + digest_info
    if pow(value, e, n).to_bytes(width, "big") != expected:
        raise ValueError("RSA signature verification failed")


def signed_stream(signature_gzip, content_gzip, pem):
    signatures = tar_members(split_gzip(signature_gzip, 1)[0][1])
    name = ".SIGN.RSA." + KEY_NAME
    if set(signatures) != {name} or signatures[name]["type"] != "file":
        raise ValueError("Unreviewed signature key or algorithm")
    verify_rsa_sha1(content_gzip, signatures[name]["data"], pem)


def parse_pkginfo(text):
    result = {}
    repeated = {"depend", "provides", "replaces", "triggers", "install_if"}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        if " = " not in line:
            raise ValueError("Invalid PKGINFO line")
        key, value = line.split(" = ", 1)
        if key in result and key not in repeated:
            raise ValueError("Duplicate PKGINFO scalar")
        if key in repeated:
            result.setdefault(key, []).extend(value.split())
        else:
            result[key] = value
    return result


def parse_database(text):
    result = {}
    for stanza in text.strip().split("\n\n"):
        fields = {}
        for line in stanza.splitlines():
            if len(line) < 2 or line[1] != ":":
                raise ValueError("Invalid APK database line")
            key, value = line[0], line[2:]
            if key == "F":
                break
            if key in fields:
                raise ValueError("Duplicate APK metadata field")
            fields[key] = value
        name = fields.get("P")
        if not name or name in result or not fields.get("V"):
            raise ValueError("Duplicate or incomplete APK package")
        result[name] = fields
    return result


def version_tokens(version):
    """Strict implementation of apk-tools v3.0.12 src/version.c token order."""
    suffixes = ["alpha", "beta", "pre", "rc", "", "cvs", "svn", "git", "hg", "p"]
    pattern = r"([0-9]+(?:\.[0-9]+)*)([a-z]?)(?P<suffix>(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*)(?:~([0-9a-f]+))?(?:-r([0-9]+))?"
    match = re.fullmatch(pattern, version)
    if not match:
        raise ValueError("Unsupported Alpine version: " + version)
    numbers, letter, suffix, commit, revision = match.groups()
    result = [(0 if index == 0 else 1, value) for index, value in enumerate(numbers.split("."))]
    if letter:
        result.append((2, letter))
    for name, number in re.findall(r"_([a-z]+)([0-9]*)", suffix):
        result.append((3, suffixes.index(name)))
        if number:
            result.append((4, number))
    if commit:
        result.append((5, commit))
    if revision is not None:
        result.append((6, revision))
    for kind, value in result:
        if kind in (0, 1, 4, 6) and int(value) >= 2**64:
            raise ValueError("Alpine numeric version overflow")
    return result + [(7, "")]


def compare_versions(left, right):
    a, b = version_tokens(left), version_tokens(right)
    for (ka, va), (kb, vb) in zip(a, b):
        if ka != kb:
            if ka == 3 and va < 4:
                return -1
            if kb == 3 and vb < 4:
                return 1
            return 1 if ka < kb else -1
        if ka in (0, 4, 6) or ka == 1 and not (va.startswith("0") or vb.startswith("0")):
            va, vb = int(va), int(vb)
        if va != vb:
            return 1 if va > vb else -1
    return 0


def dependency(atom):
    match = re.fullmatch(r"(!?)([a-zA-Z0-9._+,:/\[\]-]+)(?:(<=|>=|=|<|>)([^\s<>=~]+))?", atom)
    if not match:
        raise ValueError("Unsupported APK dependency: " + atom)
    negative, name, operator, version = match.groups()
    if version:
        version_tokens(version)
    return bool(negative), name, operator, version


def closure(packages, world=()):
    providers = {}
    count = 0
    for name, fields in packages.items():
        version_tokens(fields["V"])
        for atom in [name + "=" + fields["V"]] + fields.get("p", "").split():
            negative, provided, operator, version = dependency(atom)
            if negative or operator not in (None, "="):
                raise ValueError("Unsupported provides")
            owners = providers.setdefault(provided, [])
            if any(owner != name and (version is not None or old_version is not None) for owner, old_version in owners):
                raise ValueError("Conflicting versioned provider: " + provided)
            owners.append((name, version))
    def satisfied(atom):
        negative, name, operator, version = dependency(atom)
        found = False
        for _, offered in providers.get(name, []):
            if operator is None:
                found = True
            elif offered is not None:
                compared = compare_versions(offered, version)
                found |= {"=": compared == 0, ">=": compared >= 0, "<=": compared <= 0, ">": compared > 0, "<": compared < 0}[operator]
        return not found if negative else found
    for name, fields in packages.items():
        for atom in fields.get("D", "").split():
            count += 1
            if not satisfied(atom):
                raise ValueError("Unsatisfied dependency/conflict: " + name + " -> " + atom)
        for atom in fields.get("i", "").split():
            dependency(atom)
    for atom in world:
        if not satisfied(atom):
            raise ValueError("Unsatisfied world constraint: " + atom)
    return {"packageCount": len(packages), "dependencyCount": count, "worldConstraintCount": len(world)}


def package_fields(info):
    return {"P": info["pkgname"], "V": info["pkgver"], "A": info["arch"], "o": info["origin"], "D": " ".join(info.get("depend", [])), "p": " ".join(info.get("provides", [])), "i": " ".join(info.get("install_if", [])), "r": " ".join(info.get("replaces", []))}


def validate_package(name, item, index, pem):
    version, size, archive_hash, control_hash, payload_hash = EXPECTED[name]
    filename = name + "-" + version + ".apk"
    if any(item.get(key) != value for key, value in {"name": name, "version": version, "filename": filename, "url": BASE_URL + filename, "size": size, "sha256": archive_hash, "controlSha256": control_hash, "payloadSha256": payload_hash}.items()):
        raise ValueError("Changed reviewed APK identity: " + name)
    signature = base64.b64decode(item["signatureGzipBase64"], validate=True)
    control = base64.b64decode(item["controlGzipBase64"], validate=True)
    if sha256(control) != control_hash:
        raise ValueError("Changed APK control: " + name)
    signed_stream(signature, control, pem)
    files = tar_members(split_gzip(control, 1)[0][1])
    info = parse_pkginfo(files[".PKGINFO"]["data"].decode())
    if info["pkgname"] != name or info["pkgver"] != version or info["datahash"] != payload_hash or info["arch"] not in ("x86_64", "noarch"):
        raise ValueError("APK signed fields mismatch")
    index_fields = index[name]
    identity = "Q1" + base64.b64encode(hashlib.sha1(control).digest()).decode()
    if index_fields["C"] != identity or int(index_fields["S"]) != size:
        raise ValueError("APK index identity mismatch")
    fields = package_fields(info)
    for key in ("P", "V", "A", "o", "D", "p", "i"):
        # The official architecture-specific repository indexes the noarch
        # busybox-binsh package as x86_64. Its signed package remains noarch.
        if key == "A" and name == "busybox-binsh" and fields[key] == "noarch" and index_fields[key] == "x86_64":
            continue
        if index_fields.get(key, "") != fields.get(key, ""):
            raise ValueError("Index/control metadata mismatch: " + key)
    expected_scripts = SCRIPT_HASHES if name == "busybox" else {}
    scripts = {key: {"sha256": value["sha256"], "size": value["size"], "text": value["data"].decode()} for key, value in files.items() if key != ".PKGINFO"}
    if {key: value["sha256"] for key, value in scripts.items()} != expected_scripts or scripts != item["scripts"]:
        raise ValueError("Unreviewed package script")
    if info != item["pkginfo"] or item.get("payloadVerifiedAtCapture") is not True or item.get("signatureVerifiedAtCapture") is not True:
        raise ValueError("APK capture evidence incomplete")
    payload_metadata_hash = sha256(json.dumps(item["payloadMembers"], sort_keys=True, separators=(",", ":")).encode())
    if payload_metadata_hash != PAYLOAD_METADATA_HASHES[name] or item.get("payloadMetadataSha256") != payload_metadata_hash:
        raise ValueError("Changed captured payload metadata")
    return fields, info


def osv_affected(record, origin, version):
    affected = False
    for item in record.get("affected", []):
        if item["package"].get("ecosystem") != "Alpine:v3.25" or item["package"].get("name") != origin:
            continue
        affected |= version in item.get("versions", [])
        for span in item.get("ranges", []):
            if span["type"] != "ECOSYSTEM":
                raise ValueError("Unsupported Alpine OSV range")
            active = False
            for event in span["events"]:
                if len(event) != 1:
                    raise ValueError("Invalid OSV event")
                kind, bound = next(iter(event.items()))
                if kind == "introduced":
                    if bound == "0" or compare_versions(version, bound) >= 0:
                        active = True
                elif kind == "fixed":
                    if compare_versions(version, bound) >= 0:
                        active = False
                elif kind == "last_affected":
                    if compare_versions(version, bound) > 0:
                        active = False
                elif kind == "limit":
                    if compare_versions(version, bound) >= 0:
                        active = False
                else:
                    raise ValueError("Unsupported OSV event")
            affected |= active
    return affected


def compute_os_review(root, plan, bases):
    """Complete projected installed-package coverage of retained official feeds."""
    evidence = Path(root) / "security/evidence"
    sources, secfixes = {}, {}
    for repo in ("main", "community"):
        filename = "alpine-v3.25-" + repo + "-security.json"
        raw = (evidence / filename).read_bytes()
        if sha256(raw) != SECDB_HASHES[repo]:
            raise ValueError("Changed reviewed Alpine security database: " + repo)
        data = json.loads(raw)
        if data.get("distroversion") != "v3.25" or data.get("reponame") != repo:
            raise ValueError("Wrong Alpine security database scope")
        seen = set()
        for row in data["packages"]:
            package = row["pkg"]
            name = package["name"]
            if name in seen:
                raise ValueError("Duplicate Alpine source package")
            seen.add(name)
            secfixes.setdefault(name, []).append((repo, package.get("secfixes", {})))
        sources[repo] = {"file": filename, "url": "https://secdb.alpinelinux.org/v3.25/" + repo + ".json", "sha256": sha256(raw), "sourcePackageCount": len(seen)}
    coverage, findings, original_findings, identities = {}, [], [], set()
    projected = []
    for image in IMAGE_PACKAGES:
        base = bases["images"][image]
        installed = parse_database((evidence / base["apkDatabase"]["file"]).read_text(encoding="utf-8"))
        rows = []
        for name, previous in sorted(installed.items()):
            current = package_fields(plan["packages"][name]["pkginfo"]) if name in IMAGE_PACKAGES[image] else previous
            origin, version = current.get("o"), current["V"]
            if not origin and name != ".python-rundeps":
                raise ValueError("Unclassified origin-less Alpine package")
            entries = secfixes.get(origin, [])
            checked = set()
            for repo, fixes in entries:
                for fixed, advisories in fixes.items():
                    for advisory in advisories:
                        checked.add(advisory)
                        finding = {"image": image, "package": name, "origin": origin, "advisory": advisory, "fixed": fixed, "repository": repo}
                        if compare_versions(version, fixed) < 0:
                            findings.append(finding | {"version": version})
                        if compare_versions(previous["V"], fixed) < 0:
                            original_findings.append(finding | {"version": previous["V"]})
            if origin:
                identities.add((name, version))
                identities.add((origin, version))
                projected.append((image, name, origin, version))
            rows.append({"package": name, "installedVersion": previous["V"], "projectedVersion": version, "origin": origin, "sourceRepositories": sorted(repo for repo, _ in entries), "advisoryIdentifiersChecked": sorted(checked), "coverage": "source-secfixes" if entries else "virtual-package" if not origin else "no-source-secfix-entries"})
        coverage[image] = rows
    queries = read_json(evidence / "alpine-osv-queries.json")
    expected_identities = sorted(identities) + list(POSITIVE_CONTROLS)
    expected_queries = [{"package": {"ecosystem": "Alpine:v3.25", "name": name}, "version": version} for name, version in expected_identities]
    if queries.get("url") != "https://api.osv.dev/v1/querybatch" or queries.get("queries") != expected_queries or queries.get("identityCount") != len(identities):
        raise ValueError("Incomplete OSV projected-package query coverage")
    raw_response = queries["responseRaw"].encode()
    if sha256(raw_response) != OSV_RESPONSE_SHA256 or queries["rawResponseSha256"] != OSV_RESPONSE_SHA256 or json.loads(raw_response) != queries["response"]:
        raise ValueError("Changed reviewed OSV response")
    results = queries["response"].get("results")
    if not isinstance(results, list) or len(results) != len(expected_queries):
        raise ValueError("Incomplete OSV response")
    expected_control_indexes = list(range(len(identities), len(expected_queries)))
    if queries["positiveControlIndexes"] != expected_control_indexes:
        raise ValueError("Missing OSV positive controls")
    for index, (identity, result) in enumerate(zip(expected_identities, results)):
        ids = {row["id"] for row in result.get("vulns", [])}
        if index < len(identities):
            findings.extend({"source": "OSV query", "package": identity[0], "version": identity[1], "advisory": advisory} for advisory in sorted(ids))
        elif ids != POSITIVE_CONTROLS[identity]:
            raise ValueError("OSV ecosystem positive control failed")
    records = read_json(evidence / "alpine-osv-advisories.json")["records"]
    expected_ids = set().union(*POSITIVE_CONTROLS.values())
    if set(records) != expected_ids:
        raise ValueError("Incomplete retained Alpine OSV advisories")
    for identifier, captured in records.items():
        if captured["url"] != "https://api.osv.dev/v1/vulns/" + identifier or sha256(captured["raw"].encode()) != captured["sha256"]:
            raise ValueError("Changed raw OSV advisory")
        record = json.loads(captured["raw"])
        if record["id"] != identifier or record.get("withdrawn"):
            raise ValueError("Invalid OSV advisory identity")
        for identity, expected in POSITIVE_CONTROLS.items():
            if identifier in expected and not osv_affected(record, *identity):
                raise ValueError("OSV positive-control range mismatch")
        for image, name, origin, version in projected:
            if osv_affected(record, origin, version):
                findings.append({"source": "OSV retained range", "image": image, "package": name, "version": version, "advisory": identifier})
    return {"schemaVersion": 1, "status": "fail" if findings else "pass", "sources": sources, "coverage": coverage, "projectedPackageCount": sum(len(rows) for rows in coverage.values()), "originalFindings": original_findings, "findings": findings, "osv": {"ecosystem": "Alpine:v3.25", "projectedIdentityCount": len(identities), "queryCount": len(expected_queries), "positiveControlCount": len(POSITIVE_CONTROLS), "positiveControlAdvisoryCount": len(expected_ids), "rawResponseSha256": OSV_RESPONSE_SHA256}, **{flag: False for flag in FALSE_FLAGS}, "limitation": "Known Alpine source-package advisories in the retained main/community secdb and OSV query snapshot only. Secdb records published fixes rather than every possible unfixed issue; OSV source queries and working vulnerable-version controls supplement it. An absent database entry does not prove absence of defects. Virtual .python-rundeps is dependency metadata, not an additional compiled package. Bundled Node/Python/installer/application components are reviewed separately. These are projected source changes, not an applied patch transaction."}


def verify(root=ROOT, images=None):
    root = Path(root)
    evidence = root / "security/evidence"
    errors, output_images, input_hashes, packages = [], {}, {}, {}
    try:
        paths = ["alpine-patch-plan.json", "alpine-base-review.json", *OS_EVIDENCE_FILES]
        for filename in paths:
            raw = (evidence / filename).read_bytes()
            if not filename.endswith("-security.json"):
                raw = raw.replace(b"\r\n", b"\n")
            input_hashes["security/evidence/" + filename] = sha256(raw)
        plan = read_json(evidence / paths[0])
        bases = read_json(evidence / paths[1])
        if bases.get("schemaVersion") != 1 or bases.get("status") != "static-base-review-pass" or bases.get("findings") != []:
            raise ValueError("Incomplete base review")
        if any(bases.get(flag) is not False for flag in ("patchesApplied", "runtimeValidated", "buildExecuted", "imageExecuted")):
            raise ValueError("Base evidence overstates execution")
        if plan.get("schemaVersion") != 1 or any(plan.get(flag) is not False for flag in FALSE_FLAGS):
            raise ValueError("Patch plan must remain unapplied and unexecuted")
        if plan.get("scriptReview", {}).get("status") != "static-review-pass" or plan["scriptReview"].get("scriptsExecuted") is not False:
            raise ValueError("Missing static script review")
        if set(plan["packages"]) != set(EXPECTED) or set(plan["images"]) != set(IMAGE_PACKAGES):
            raise ValueError("Unexpected Alpine patch coverage")
        pem = plan["signingKey"]["pem"]
        if plan["signingKey"].get("name") != KEY_NAME or sha256(pem.encode()) != KEY_SHA256:
            raise ValueError("Untrusted Alpine signing key")
        index_raw = base64.b64decode(plan["index"]["gzipBase64"], validate=True)
        if sha256(index_raw) != INDEX_SHA256 or plan["index"].get("url") != BASE_URL + "APKINDEX.tar.gz":
            raise ValueError("Changed reviewed Alpine index")
        index_streams = split_gzip(index_raw, 2)
        signed_stream(index_streams[0][0], index_streams[1][0], pem)
        index_files = tar_members(index_streams[1][1])
        if set(index_files) != {"DESCRIPTION", "APKINDEX"}:
            raise ValueError("Unexpected index members")
        index = parse_database(index_files["APKINDEX"]["data"].decode())
        replacement_fields, infos = {}, {}
        for name in EXPECTED:
            replacement_fields[name], infos[name] = validate_package(name, plan["packages"][name], index, pem)
            packages[name] = {"version": EXPECTED[name][0], "sha256": EXPECTED[name][2], "signatureVerified": True, "signedPayloadSha256": EXPECTED[name][4]}
        for image, names in IMAGE_PACKAGES.items():
            base = bases["images"][image]
            image_plan = plan["images"][image]
            if image_plan.get("packageNames") != names or image_plan.get("imageDigest") != IMAGE_DIGESTS[image]:
                raise ValueError("Incorrect image patch targets: " + image)
            if not base["image"].endswith("@" + IMAGE_DIGESTS[image]):
                raise ValueError("Changed reviewed Alpine base")
            files = base["files"]
            # Pin the complete captured maps, including absent script variants,
            # world constraints and trigger lists. Self-consistent hashes on
            # selectively shortened evidence must not establish completeness.
            if sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()) != BASE_FILES_SHA256[image]:
                raise ValueError("Changed complete base file map: " + image)
            if files["etc/apk/keys/" + KEY_NAME]["sha256"] != KEY_SHA256 or files["etc/apk/keys/" + KEY_NAME]["text"] != pem:
                raise ValueError("Signing key not in reviewed base")
            db = base["apkDatabase"]
            raw = (evidence / db["file"]).read_bytes()
            input_hashes["security/evidence/" + db["file"]] = sha256(raw)
            if sha256(raw) != DATABASE_SHA256[image] or db["sha256"] != DATABASE_SHA256[image] or len(raw) != db["size"]:
                raise ValueError("Changed base APK database")
            installed = parse_database(raw.decode())
            world_file = files["etc/apk/world"]
            if sha256(world_file["text"].encode()) != world_file["sha256"]:
                raise ValueError("Changed base world constraints")
            world = world_file["text"].split()
            closure(installed, world)
            for name in names:
                if name not in installed or compare_versions(installed[name]["V"], EXPECTED[name][0]) >= 0:
                    raise ValueError("Unexpected installed patch predecessor")
                installed[name] = replacement_fields[name]
            counts = closure(installed, world)
            validate_scripts(base, plan, names)
            if images is not None:
                declared = images["images"][image]
                if declared["manifestDigest"] != IMAGE_DIGESTS[image] or declared["immutableReference"] != base["image"]:
                    raise ValueError("Image report and patch plan disagree")
            output_images[image] = counts | {"patchCount": len(names), "plannedVersions": {name: EXPECTED[name][0] for name in names}, "imageDigest": IMAGE_DIGESTS[image]}
        os_review = compute_os_review(root, plan, bases)
        recorded_os_review = read_json(evidence / "alpine-os-advisories.json")
        if {key: value for key, value in recorded_os_review.items() if key != "observedAt"} != os_review:
            raise ValueError("Stale or incomplete projected Alpine advisory report")
        if os_review["findings"]:
            raise ValueError("Projected Alpine packages retain known advisories")
    except (KeyError, ValueError, TypeError, OSError, UnicodeError, tarfile.TarError, zlib.error) as exc:
        errors.append(str(exc))
    return {"schemaVersion": 1, "observedAt": dt.datetime.now(dt.timezone.utc).isoformat(), "status": "fail" if errors else "pass", "errors": errors, "images": output_images, "inputHashes": input_hashes, "packages": packages, **{flag: False for flag in FALSE_FLAGS}, "scope": "Signed-index/control replay, exact captured archive pins, complete installed dependency/world closure, and reviewed upgrade scripts. No package transaction or runtime validation."}


def validate_scripts(base, plan, names):
    files = base["files"]
    for path, record in files.items():
        if "text" in record and (sha256(record["text"].encode()) != record["sha256"] or len(record["text"].encode()) != record["size"]):
            raise ValueError("Changed base text evidence: " + path)
    scripts = files["lib/apk/db/scripts.tar.gz"]["members"]
    for name in names:
        relevant = {key.rsplit(".", 1)[1]: record for key, record in scripts.items() if key.startswith(name + "-") and re.match(re.escape(name) + r"-[0-9].*\.X1[0-9a-f]+\.", key)}
        expected = {key.lstrip("."): value for key, value in SCRIPT_HASHES.items()} if name == "busybox" else {}
        if {key: value["sha256"] for key, value in relevant.items()} != expected:
            raise ValueError("Unreviewed installed package scripts: " + name)
        for record in relevant.values():
            if sha256(record["text"].encode()) != record["sha256"] or len(record["text"].encode()) != record["size"]:
                raise ValueError("Changed old script text")
    paths = set(base["filesystemPaths"])
    for path in ("etc/apk/config", "lib/apk/config", "bin/bbsuid", "bin/busybox-extras"):
        if path in paths or path not in base["absentPaths"]:
            raise ValueError("Unexpected APK configuration or optional trigger executable")
    for prefix in ("etc/apk/commit_hooks.d", "lib/apk/commit_hooks.d", "usr/lib/apk/commit_hooks.d", "lib/modules", "usr/lib/modules"):
        if any(path == prefix or path.startswith(prefix + "/") for path in paths) or prefix not in base["absentPathPrefixes"]:
            raise ValueError("Unreviewed commit hook or kernel-module trigger")
    trigger_lines = files["lib/apk/db/triggers"]["text"].splitlines()
    allowed = {"Q1BxzC9zo4BrORZKDsIMwBQ6LHFXA=": ["/bin", "/usr/bin", "/sbin", "/usr/sbin", "/lib/modules/*", "/usr/lib/modules/*"], "Q1OJW/1NoHGX+JQJzVvsbbckZQvB8=": ["/usr/share/ca-certificates", "/usr/local/share/ca-certificates", "/etc/ssl/certs", "/etc/ca-certificates/update.d"]}
    for line in trigger_lines:
        identity, *patterns = line.split()
        if identity not in allowed or patterns != allowed[identity]:
            raise ValueError("Unreviewed installed trigger")
        if identity != "Q1BxzC9zo4BrORZKDsIMwBQ6LHFXA=":
            for name in names:
                for member in plan["packages"][name]["payloadMembers"]:
                    parent = "/" + str(PurePosixPath(member["path"]).parent)
                    if any(fnmatch.fnmatchcase(parent, pattern) for pattern in patterns):
                        raise ValueError("Unexpected external trigger activated")


if __name__ == "__main__":
    report = verify(ROOT, read_json(ROOT / "security/evidence/reviewed-images.json"))
    destination = ROOT / "security/evidence/alpine-patch-plan-verification.json"
    destination.write_bytes((json.dumps(report, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({"status": report["status"], "errors": report["errors"], "images": report["images"]}, indent=2))
    raise SystemExit(bool(report["errors"]))
