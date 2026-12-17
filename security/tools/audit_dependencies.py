"""Static lock and artifact audit. Never installs, extracts, imports, or runs packages.

Only Python's standard library is used. Downloaded bytes must match the reviewed
lock before tar/zip metadata is parsed. Cache files are quarantined data.
"""
import base64
import concurrent.futures
import configparser
import csv
import datetime
import email
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import time
import urllib.parse
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "security" / "evidence" / "dependency-audit.json"
CACHE = ROOT / "security" / "quarantine" / "packages"
AUDITED_COMMIT = "8c4eb3b768138125edbec9b94339a2296cd29353"
ALLOWED_HOSTS = {"registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "api.osv.dev"}
MAX_DOWNLOAD = 80 * 1024 * 1024
MAX_EXPANDED = 400 * 1024 * 1024
MAX_MEMBERS = 50000
MAX_TEXT = 12 * 1024 * 1024

class RestrictedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def check_url(url):
    p = urllib.parse.urlsplit(url)
    if p.scheme != "https" or p.hostname not in ALLOWED_HOSTS or p.username or p.password or p.port:
        raise ValueError("Unapproved remote origin: " + url)

OPENER = urllib.request.build_opener(RestrictedRedirect)

def request(url, body=None):
    check_url(url)
    headers = {"User-Agent": "QuilterScaffold-static-security-audit", "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(), headers=headers)
            with OPENER.open(req, timeout=60) as res:
                check_url(res.url)
                result = res.read(MAX_DOWNLOAD + 1)
                if len(result) > MAX_DOWNLOAD:
                    raise ValueError("Download exceeds audit size cap")
                return result
        except Exception:
            if attempt == 2:
                raise
            time.sleep(attempt + 1)

def remote_json(url, body=None):
    return json.loads(request(url, body))

def digest(data):
    return hashlib.sha256(data).hexdigest()

def integrity_ok(data, integrity):
    parts = integrity.split()
    if not parts or any(not p.startswith("sha512-") for p in parts):
        return False
    return any(base64.b64encode(hashlib.sha512(data).digest()).decode() == p[7:] for p in parts)

def cached(url, checksum, algorithm, suffix):
    check_url(url)
    key = hashlib.sha256((algorithm + ":" + checksum).encode()).hexdigest()
    dest = CACHE / (key + suffix)
    raw = dest.read_bytes() if dest.exists() else request(url)
    valid = integrity_ok(raw, checksum) if algorithm == "sri" else hashlib.sha256(raw).hexdigest() == checksum
    if not valid:
        raise ValueError("Downloaded/cached bytes do not match reviewed lock")
    if not dest.exists():
        dest.write_bytes(raw)
    return raw

def safe_path(name):
    if not name or "\x00" in name or "\\" in name or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return False
    return ".." not in PurePosixPath(name).parts

def inspect_tar(raw, npm=False):
    findings = []
    manifests = []
    embedded = []
    count = 0
    total = 0
    root_manifest = None
    binding_gyp = False
    seen_paths = set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        for entry in archive:
            count += 1
            total += entry.size
            if count > MAX_MEMBERS or total > MAX_EXPANDED:
                raise ValueError("Archive exceeds review limits")
            canonical_path = str(PurePosixPath(entry.name))
            if canonical_path in seen_paths:
                findings.append("Duplicate archive member: " + entry.name)
            seen_paths.add(canonical_path)
            if not safe_path(entry.name):
                findings.append("Unsafe member path: " + entry.name)
            if not (entry.isfile() or entry.isdir()):
                findings.append("Non-file/directory member: " + entry.name)
            if entry.sparse:
                findings.append("Sparse file member: " + entry.name)
            if len(PurePosixPath(entry.name).parts) == 2 and PurePosixPath(entry.name).name == "binding.gyp":
                binding_gyp = True
            if not npm or not entry.isfile() or entry.size > MAX_TEXT:
                continue
            if entry.name.endswith("package.json"):
                try:
                    manifest = json.load(archive.extractfile(entry))
                except (ValueError, UnicodeError):
                    continue
                if len(PurePosixPath(entry.name).parts) == 2 and PurePosixPath(entry.name).name == "package.json":
                    if root_manifest is not None:
                        findings.append("Multiple root package manifests")
                    root_manifest = manifest
                if isinstance(manifest, dict) and manifest.get("name") and manifest.get("version"):
                    manifests.append({"path": entry.name, "name": manifest["name"], "version": manifest["version"]})
            elif re.search(r"\.(?:js|cjs|mjs|json|txt)$", entry.name):
                source = archive.extractfile(entry).read().decode("utf-8", "replace")
                # Rolldown/Vite bundled pnpm region and source labels.
                for name, version in re.findall(r"node_modules/\.pnpm/((?:@[^/@\s]+[+/])?[^/@\s]+)@(\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?)", source):
                    embedded.append({"name": name.replace("+", "/") if name.startswith("@") else name, "version": version, "source": entry.name})
    return {"member_count": count, "expanded_bytes": total, "findings": findings,
            "manifest": root_manifest, "embedded_manifests": manifests,
            "embedded_source_labels": embedded, "root_binding_gyp": binding_gyp}

def inspect_wheel(raw, expected):
    findings = []
    entries = []
    metadata = []
    records = []
    record_count = 0
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        if len(infos) > MAX_MEMBERS or sum(i.file_size for i in infos) > MAX_EXPANDED:
            raise ValueError("Wheel exceeds review limits")
        members = {}
        for info in infos:
            name = info.filename
            canonical_path = str(PurePosixPath(name))
            if canonical_path in members:
                findings.append("Duplicate wheel path: " + name)
            members[canonical_path] = info
            if not safe_path(name):
                findings.append("Unsafe wheel path: " + name)
            file_type = stat.S_IFMT(info.external_attr >> 16)
            if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                findings.append("Wheel non-file/directory member: " + name)
            # Check target-platform suffixes, not only this audit host's suffixes.
            # Sourceless bytecode and native extensions are importable too.
            basename = PurePosixPath(name).name
            startup_module = re.fullmatch(
                r"(?:sitecustomize|usercustomize)(?:\.[^.]+)*\.(?:py|pyc|pyo|so|pyd)", basename
            )
            startup_package = (
                any(part in ("sitecustomize", "usercustomize") for part in PurePosixPath(name).parts[:-1])
                and re.fullmatch(r"__init__(?:\.[^.]+)*\.(?:py|pyc|pyo|so|pyd)", basename)
            )
            if name.endswith(".pth") or startup_module or startup_package:
                findings.append("Python startup hook: " + name)
            if info.is_dir():
                continue
            if name.endswith(".dist-info/entry_points.txt"):
                entries.append({"path": name, "text": archive.read(info).decode("utf-8")})
            if name.endswith(".dist-info/METADATA"):
                msg = email.message_from_bytes(archive.read(info))
                metadata.append({"name": msg.get("Name"), "version": msg.get("Version")})
            if name.endswith(".dist-info/RECORD"):
                records.append(info)
        if len(records) != 1:
            findings.append("Wheel must contain exactly one RECORD")
        else:
            record = records[0]
            record_path = str(PurePosixPath(record.filename))
            signatures = {record_path + ".jws", record_path + ".p7s"}
            recorded = set()
            for row in csv.reader(io.StringIO(archive.read(record).decode("utf-8"))):
                if len(row) != 3:
                    findings.append("Malformed RECORD row")
                    continue
                path, hash_value, size = row
                canonical_path = str(PurePosixPath(path))
                if canonical_path in recorded:
                    findings.append("Duplicate RECORD path: " + path)
                recorded.add(canonical_path)
                if not safe_path(path):
                    findings.append("Unsafe RECORD path: " + path)
                    continue
                if canonical_path not in members:
                    findings.append("RECORD references absent member: " + path)
                    continue
                info = members[canonical_path]
                if info.is_dir():
                    findings.append("RECORD references directory: " + path)
                    continue
                if canonical_path in signatures:
                    findings.append("Signature file must not appear in RECORD: " + path)
                    continue
                if canonical_path == record_path:
                    if hash_value or size:
                        findings.append("RECORD self-entry must omit hash and size")
                    else:
                        record_count += 1
                    continue
                if not hash_value or not size:
                    findings.append("RECORD missing hash or size: " + path)
                    continue
                if "=" not in hash_value:
                    findings.append("Malformed RECORD hash: " + path)
                    continue
                alg, value = hash_value.split("=", 1)
                if alg not in ("sha256", "sha384", "sha512"):
                    findings.append("Unexpected RECORD hash: " + alg)
                    continue
                if not re.fullmatch(r"[0-9]+", size) or len(size) > 20:
                    findings.append("Invalid RECORD size: " + path)
                    continue
                data = archive.read(info)
                computed = base64.urlsafe_b64encode(hashlib.new(alg, data).digest()).decode().rstrip("=")
                if computed != value or int(size) != len(data):
                    findings.append("RECORD integrity mismatch: " + path)
                else:
                    record_count += 1
            for path, info in members.items():
                if not info.is_dir() and path not in signatures and path not in recorded:
                    findings.append("Wheel member absent from RECORD: " + info.filename)
        canonical = lambda s: re.sub(r"[-_.]+", "-", s).lower()
        if len(metadata) != 1 or canonical(metadata[0]["name"]) != canonical(expected["name"]) or metadata[0]["version"] != expected["version"]:
            findings.append("Wheel package identity mismatch")
        # These exact entry points were manually reviewed. Neither is an automatic Python startup hook.
        allowed_entry_points = {
            "flask": {"console_scripts": {"flask": "flask.cli:main"}},
            "jinja2": {"babel.extractors": {"jinja2": "jinja2.ext:babel_extract[i18n]"}},
        }
        for item in entries:
            parser = configparser.ConfigParser(interpolation=None)
            parser.read_string(item["text"])
            actual = {section: dict(parser[section]) for section in parser.sections()}
            if actual != allowed_entry_points.get(expected["name"], {}):
                findings.append("Unreviewed wheel entry points: " + item["path"])
        return {"member_count": len(infos), "expanded_bytes": sum(i.file_size for i in infos),
                "record_entries_verified": record_count, "metadata": metadata,
                "entry_points": entries, "findings": findings}

def inventory():
    identities = {}
    lockfiles = {}
    for rel in ("frontend/package-lock.json", "frontend/package.json", "backend/uv.lock", "backend/pyproject.toml"):
        data = (ROOT / rel).read_bytes()
        original = subprocess.check_output(["git", "show", AUDITED_COMMIT + ":" + rel], cwd=ROOT)
        normalized = data.replace(b"\r\n", b"\n")
        if normalized != original.replace(b"\r\n", b"\n"):
            raise ValueError("Reviewed input changed: " + rel)
        lockfiles[rel] = {"sha256": digest(data), "normalized_sha256": digest(normalized),
                         "audited_git_blob": subprocess.check_output(["git", "rev-parse", AUDITED_COMMIT + ":" + rel], cwd=ROOT).decode().strip(),
                         "matches_audited_commit_ignoring_crlf": True}
    lock = json.loads((ROOT / "frontend/package-lock.json").read_text())
    if lock["lockfileVersion"] != 3:
        raise ValueError("Unsupported npm lock format")
    npm = []
    for path, item in lock["packages"].items():
        if not path:
            continue
        name = path.rsplit("node_modules/", 1)[-1]
        key = (name, item["version"])
        check_url(item["resolved"])
        if urllib.parse.urlsplit(item["resolved"]).hostname != "registry.npmjs.org":
            raise ValueError("npm source is not the public registry")
        if not item.get("integrity", "").startswith("sha512-") or item.get("link"):
            raise ValueError("npm package lacks expected strong integrity")
        if key not in identities:
            record = {"name": name, "version": item["version"], "url": item["resolved"],
                      "integrity": item["integrity"], "lock_locations": [path],
                      "lock_has_install_script": item.get("hasInstallScript", False)}
            identities[key] = record
            npm.append(record)
        else:
            if identities[key]["url"] != item["resolved"] or identities[key]["integrity"] != item["integrity"]:
                raise ValueError("Inconsistent identity in npm lock")
            identities[key]["lock_locations"].append(path)
    # Parse only this reviewed uv lock's simple package and artifact forms without installing TOML libraries.
    py = []
    for block in (ROOT / "backend/uv.lock").read_text().split("[[package]]")[1:]:
        name = re.search(r'^name = "([^"]+)"$', block, re.M).group(1)
        version = re.search(r'^version = "([^"]+)"$', block, re.M).group(1)
        source = re.search(r'^source = (\{[^\n]+\})$', block, re.M).group(1)
        if source == '{ virtual = "." }':
            continue
        if source != '{ registry = "https://pypi.org/simple" }':
            raise ValueError("Unexpected Python source")
        artifacts = []
        pattern = r'\{ url = "([^"]+)", hash = "sha256:([a-f0-9]{64})", size = (\d+), upload-time = "[^"]+" \}'
        for url, checksum, size in re.findall(pattern, block):
            check_url(url)
            if urllib.parse.urlsplit(url).hostname != "files.pythonhosted.org":
                raise ValueError("Unexpected Python artifact host")
            artifacts.append({"url": url, "sha256": checksum, "size": int(size)})
        if len(artifacts) != block.count("{ url ="):
            raise ValueError("Unsupported artifact format")
        if not artifacts:
            raise ValueError("Python dependency lacks pinned artifacts")
        py.append({"name": name, "version": version, "artifacts": artifacts})
    return lockfiles, npm, py

def audit_npm(item):
    result = dict(item)
    try:
        metadata_url = "https://registry.npmjs.org/" + urllib.parse.quote(item["name"], safe="") + "/" + item["version"]
        meta = remote_json(metadata_url)
        dist = meta["dist"]
        if meta["name"] != item["name"] or meta["version"] != item["version"]:
            raise ValueError("Registry package identity differs from lock")
        if dist["tarball"] != item["url"] or dist["integrity"] != item["integrity"]:
            raise ValueError("Registry archive URL/integrity differs from lock")
        raw = cached(item["url"], item["integrity"], "sri", ".tgz")
        archive = inspect_tar(raw, npm=True)
        manifest = archive.pop("manifest")
        if not manifest or manifest.get("name") != item["name"] or manifest.get("version") != item["version"]:
            raise ValueError("npm archive package identity mismatch")
        scripts = manifest.get("scripts", {})
        hooks = {k: scripts[k] for k in ("preinstall", "install", "postinstall") if scripts.get(k)}
        if hooks:
            archive["findings"].append("Package declares installation hooks")
        if archive["root_binding_gyp"] and not scripts.get("install"):
            archive["findings"].append("Implicit node-gyp installation hook")
        result.update({"metadata_url": metadata_url, "metadata_match": True,
                       "sha256": digest(raw), "download_bytes": len(raw),
                       "lock_integrity_verified_before_archive_parsing": True,
                       "install_hooks": hooks, "archive": archive, "status": "pass" if not archive["findings"] else "blocked"})
    except Exception as exc:
        result.update({"status": "blocked", "error": str(exc)})
    return result

def audit_python(item):
    result = {"name": item["name"], "version": item["version"], "artifacts": []}
    try:
        url = "https://pypi.org/pypi/" + item["name"] + "/" + item["version"] + "/json"
        metadata = remote_json(url)
        published = {x["url"]: x for x in metadata["urls"]}
        result["metadata_url"] = url
        for artifact in item["artifacts"]:
            record = dict(artifact)
            try:
                official = published[artifact["url"]]
                if official["digests"]["sha256"] != artifact["sha256"] or official["size"] != artifact["size"]:
                    raise ValueError("PyPI artifact metadata differs from reviewed lock")
                suffix = ".whl" if artifact["url"].endswith(".whl") else ".tar.gz"
                raw = cached(artifact["url"], artifact["sha256"], "sha256", suffix)
                if len(raw) != artifact["size"]:
                    raise ValueError("Python artifact size mismatch")
                archive = inspect_wheel(raw, item) if suffix == ".whl" else inspect_tar(raw)
                record.update({"metadata_match": True, "lock_integrity_verified_before_archive_parsing": True,
                               "archive": archive, "status": "pass" if not archive["findings"] else "blocked"})
            except Exception as exc:
                record.update({"status": "blocked", "error": str(exc)})
            result["artifacts"].append(record)
        result["status"] = "pass" if all(x["status"] == "pass" for x in result["artifacts"]) else "blocked"
    except Exception as exc:
        result.update({"status": "blocked", "error": str(exc)})
    return result

def advisories(npm, py):
    queries = [{"package": {"name": p["name"], "ecosystem": "npm"}, "version": p["version"]} for p in npm]
    queries += [{"package": {"name": p["name"], "ecosystem": "PyPI"}, "version": p["version"]} for p in py]
    result = {"osv": [], "npm_bulk": None, "errors": []}
    try:
        for start in range(0, len(queries), 80):
            batch = queries[start:start + 80]
            response = remote_json("https://api.osv.dev/v1/querybatch", {"queries": batch})
            if len(response["results"]) != len(batch):
                raise ValueError("Incomplete OSV response")
            result["osv"].extend({"query": q, "result": r} for q, r in zip(batch, response["results"]))
    except Exception as exc:
        result["errors"].append("OSV: " + str(exc))
    try:
        payload = {}
        for p in npm:
            payload.setdefault(p["name"], []).append(p["version"])
        result["npm_bulk"] = remote_json("https://registry.npmjs.org/-/npm/v1/security/advisories/bulk", payload)
    except Exception as exc:
        result["errors"].append("npm advisories: " + str(exc))
    result["status"] = "blocked" if result["errors"] or result["npm_bulk"] or any(x["result"].get("vulns") for x in result["osv"]) else "pass"
    return result

def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    CACHE.mkdir(parents=True, exist_ok=True)
    locks, npm, py = inventory()
    report = {"schema": 1, "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "audited_commit": AUDITED_COMMIT, "method": "standard-library static review; hashes verified before archive parsing; no extraction, install, build, or package execution",
              "inputs": locks, "npm": [], "python": [],
              "limits": ["Native binaries are integrity checked, not reverse engineered.",
                         "No dynamic package behavior, runtime network traffic, or load testing.",
                         "Advisory databases can be incomplete.",
                         "This report excludes base images, package managers, and their embedded components.",
                         "Archive path checks do not prove every parser is free from defects."]}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = {pool.submit(audit_npm, p): "npm" for p in npm}
        futures.update({pool.submit(audit_python, p): "python" for p in py})
        for i, future in enumerate(concurrent.futures.as_completed(futures), 1):
            category = futures[future]
            row = future.result()
            report[category].append(row)
            print(category, row["name"], row["version"], row["status"], flush=True)
            if i % 10 == 0:
                OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    report["npm"].sort(key=lambda x: (x["name"], x["version"]))
    report["python"].sort(key=lambda x: (x["name"], x["version"]))
    embedded = {}
    known = {(p["name"], p["version"]) for p in npm}
    for package in report["npm"]:
        archive = package.get("archive", {})
        for component in archive.get("embedded_manifests", []) + archive.get("embedded_source_labels", []):
            key = (component["name"], component["version"])
            if key not in known:
                embedded.setdefault(key, {"name": key[0], "version": key[1], "evidence": []})["evidence"].append({
                    "container_package": package["name"],
                    "path": component.get("source", component.get("path")),
                })
    report["embedded_npm_components"] = list(embedded.values())
    report["advisories"] = advisories(npm + report["embedded_npm_components"], py)
    report["input_drift"] = [
        rel for rel, details in locks.items()
        if digest((ROOT / rel).read_bytes()) != details["sha256"]
    ]
    report["completed_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    report["audit_tool_sha256"] = digest(Path(__file__).read_bytes())
    report["status"] = "pass" if not report["input_drift"] and report["advisories"]["status"] == "pass" and all(p["status"] == "pass" for p in report["npm"] + report["python"]) else "blocked"
    report["summary"] = {"npm_lock_locations": sum(len(p["lock_locations"]) for p in npm),
                         "npm_distinct_archives": len(npm), "python_packages": len(py),
                         "python_artifacts": sum(len(p["artifacts"]) for p in py),
                         "additional_embedded_npm_versions": len(report["embedded_npm_components"])}
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "summary": report["summary"], "report": str(OUT)}), flush=True)
    return 0 if report["status"] == "pass" else 1

if __name__ == "__main__":
    sys.exit(main())
