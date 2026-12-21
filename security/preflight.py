"""Fail-closed static safety gate. This program never builds or starts anything."""
from __future__ import annotations

import ast
import datetime as dt
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MAX_EVIDENCE_AGE = dt.timedelta(days=7)
SENTINEL = "__CONFIG_INSPECTION_ONLY__"
PLATFORM = "linux/amd64"
EXECUTION_BLOCKER = "Builds remain prohibited by the current user instruction"
PNPM_SHA256 = "80db3c56a93e915268e9e0f44cf98df41be811a0014bc01bbb9c1a732fc211cf"
PNPM_URL = "https://registry.npmjs.org/pnpm/-/pnpm-11.29.1.tgz"
PNPM_INSTALL = "RUN node /opt/pnpm/bin/pnpm.mjs install --frozen-lockfile --ignore-scripts --ignore-pnpmfile --pm-on-fail=ignore --config.runtime=false --config.runtime-on-fail=error --config.update-notifier=false"
REMOVE_INHERITED_INSTALLERS = "RUN rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/pnpm /usr/local/bin/pnpx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn*"
PNPM_ADD = "ADD --checksum=sha256:" + PNPM_SHA256 + " " + PNPM_URL + " /tmp/pnpm.tgz"
PNPM_UNPACK = "RUN mkdir /opt/pnpm && tar -xzf /tmp/pnpm.tgz --strip-components=1 -C /opt/pnpm && rm /tmp/pnpm.tgz"
WHEEL_INSTALL = "RUN --network=none python -I -S -m venv --without-pip /opt/venv && python -I -S /opt/install_wheels.py"
REMOVE_INHERITED_PIP = "/usr/local/lib/python3.13/site-packages/pip /usr/local/lib/python3.13/site-packages/pip-*.dist-info /usr/local/lib/python3.13/ensurepip /usr/local/bin/pip*"
PYTHON_BACKPORT_ADD = "ADD --checksum=sha256:d88db01f53951c92be73570dc4005907349ec5da4a34f4beeaf808ed87dc5909 --chmod=444 https://raw.githubusercontent.com/python/cpython/56d893d8d44b75f2bd70d41d4a943346247d4603/Lib/http/cookiejar.py /usr/local/lib/python3.13/http/cookiejar.py"
PYTHON_BACKPORT_CLEANUP = "RUN --network=none rm -f /usr/local/lib/python3.13/http/__pycache__/cookiejar.*.pyc /usr/local/lib/python3.13/http/cookiejar.pyc /usr/local/lib/python3.13/http/cookiejar.pyo"
IGNORED_APP_DIRS = {"backend/.venv", "frontend/node_modules", "frontend/dist"}
REQUIRED_INPUTS = {
    "docker-compose.yml", "backend/Dockerfile", "frontend/Dockerfile",
    "backend/.dockerignore", "frontend/.dockerignore", "backend/main.py",
    "backend/server/__init__.py", "backend/pyproject.toml", "backend/uv.lock",
    "backend/install_wheels.py", "backend/wheel-install-plan.json",
    "security/tools/test_install_wheels.py", "security/evidence/python-wheel-install-plan.json",
    "security/evidence/removed-tooling-advisories.json",
    "frontend/package.json", "frontend/package-lock.json", "frontend/pnpm-lock.yaml", "frontend/pnpm-workspace.yaml",
    "frontend/vite.config.ts", "security/empty.env", "security/preflight.py", "security/remote_dev.py",
    "security/tools/audit_dependencies.py", "security/tools/test_preflight.py",
    "security/tools/test_audit_dependencies.py", "security/tools/verify_image_metadata.py",
    "security/tools/test_verify_image_metadata.py",
    "security/tools/verify_frontend_lock.py", "security/tools/test_verify_frontend_lock.py",
    "security/tools/convert_frontend_lock.py", "security/tools/test_convert_frontend_lock.py",
    "security/evidence/dependency-audit.json", "security/evidence/reviewed-images.json",
    "security/evidence/reviewed-installer.json", "security/evidence/frontend-lock-conversion.json",
    "security/evidence/frontend-lock-verification.json",
    "security/tools/verify_alpine_patch_plan.py", "security/tools/test_verify_alpine_patch_plan.py",
    "security/tools/verify_musl_removal.py", "security/tools/test_verify_musl_removal.py",
    "security/evidence/alpine-patch-plan.json", "security/evidence/alpine-patch-plan-verification.json",
    "security/evidence/alpine-base-review.json", "security/evidence/alpine-runtime-compatibility.json",
    "security/evidence/alpine-os-advisories.json", "security/evidence/alpine-osv-queries.json",
    "security/evidence/alpine-osv-advisories.json", "security/evidence/alpine-v3.25-main-security.json",
    "security/evidence/alpine-v3.25-community-security.json",
    "security/evidence/debian-residual-advisories.json", "security/evidence/glibc-removal-review.json",
    "security/evidence/node-amd64-apk-installed.txt", "security/evidence/python-amd64-apk-installed.txt",
    "security/tools/refresh_advisories.py", "security/tools/verify_advisory_refresh.py",
    "security/tools/test_verify_advisory_refresh.py", "security/tools/verify_python_backport.py",
    "security/tools/test_verify_python_backport.py", "security/evidence/advisory-refresh-2026-12-20.json",
    "security/evidence/python-backport-plan.json", "security/REASSESSMENT.md",
}
REQUIRED_INPUTS |= {"security/evidence/cpython-cookiejar/" + name for name in (
    "image-cookiejar.txt", "upstream-tag-cookiejar.txt", "upstream-fixed-cookiejar.txt",
    "upstream-fix.patch", "backend-before.Dockerfile.txt")}
REQUIRED_INPUTS |= {
    "security/evidence/" + name + suffix
    for name in ("node", "python")
    for suffix in ("-index.json", "-amd64-manifest.json", "-amd64-config.json", "-amd64-verified-inventory.json")
}

def normalized_hash(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()

def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def reviewed_hash(rel, data):
    # Signed metadata and extracted binary-evidence members must keep exact bytes.
    raw_suffixes = ("-InRelease", "-dpkg-status.txt", "-apk-installed.txt", "-amd64-manifest.json", "-amd64-config.json", "-index.json")
    if rel.startswith("security/evidence/") and (rel.endswith(raw_suffixes) or rel.endswith("-security.json") or rel.startswith("security/evidence/cpython-cookiejar/")):
        return hashlib.sha256(data).hexdigest()
    return normalized_hash(data)

def read_json(path: Path):
    # Strict duplicate-key rejection avoids a reviewer/parser disagreement.
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key: " + key)
            result[key] = value
        return result
    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)

def fresh(value, label, now):
    try:
        observed = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if observed.tzinfo is None:
            return [label + ": missing timezone"]
        age = now - observed
        if age < -dt.timedelta(minutes=5):
            return [label + ": evidence is dated in the future"]
        if age > MAX_EVIDENCE_AGE:
            return [label + ": evidence is older than seven days"]
    except (TypeError, ValueError):
        return [label + ": missing or invalid timestamp"]
    return []

def is_reparse(path):
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)

def checked_path(root, rel):
    if not isinstance(rel, str) or "\\" in rel or not rel or rel.startswith("/") or ":" in rel or ".." in rel.split("/"):
        raise ValueError("Unsafe reviewed path: " + str(rel))
    path = root / rel
    for component in (path, *path.parents):
        if component == root.parent:
            break
        if component.exists() and is_reparse(component):
            raise ValueError("Symlink/reparse point in reviewed path: " + rel)
        if component == root:
            break
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("Reviewed path escapes repository: " + rel)
    return path

def validate_snapshot(root, snapshot, now):
    errors = []
    if snapshot.get("schema") != 1:
        errors.append("Reviewed-input snapshot schema is unsupported")
    errors += fresh(snapshot.get("reviewedAt"), "Reviewed inputs", now)
    files = snapshot.get("files")
    if not isinstance(files, dict):
        return errors + ["Reviewed-input files are missing"]
    for missing in sorted(REQUIRED_INPUTS - set(files)):
        errors.append("Safety-critical input is not snapshotted: " + missing)
    for rel, expected in files.items():
        try:
            path = checked_path(root, rel)
            if not re.fullmatch(r"[a-f0-9]{64}", str(expected)):
                errors.append("Invalid reviewed hash: " + rel)
            elif not path.is_file():
                errors.append("Reviewed input is missing: " + rel)
            elif reviewed_hash(rel, path.read_bytes()) != expected:
                errors.append("Reviewed input changed: " + rel)
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
    # New files can expand a COPY or bind mount even when known files are unchanged.
    for directory in ("backend", "frontend"):
        base = root / directory
        if not base.is_dir():
            errors.append("Application directory is missing: " + directory)
            continue
        for parent, dirs, names in os.walk(base, followlinks=False, onerror=lambda exc: errors.append("Cannot inventory application files: " + str(exc))):
            for name in list(dirs):
                child = Path(parent) / name
                if is_reparse(child):
                    errors.append("Unreviewed directory link: " + child.relative_to(root).as_posix())
                    dirs.remove(name)
                elif child.relative_to(root).as_posix() in IGNORED_APP_DIRS:
                    dirs.remove(name)
            for name in names:
                path = Path(parent) / name
                rel = path.relative_to(root).as_posix()
                if is_reparse(path):
                    errors.append("Unreviewed file link: " + rel)
                elif rel not in files:
                    errors.append("Unreviewed application file: " + rel)
    return errors

def validate_dependencies(root, report, now):
    errors = []
    if report.get("schema") != 1 or report.get("status") != "pass":
        errors.append("Dependency audit has not passed")
    errors += fresh(report.get("completed_utc"), "Dependency audit", now)
    if report.get("input_drift") != []:
        errors.append("Dependency audit detected input drift or omitted the drift check")
    tool = root / "security/tools/audit_dependencies.py"
    if not tool.is_file() or report.get("audit_tool_sha256") != file_hash(tool):
        errors.append("Dependency audit tool changed or lacks its recorded hash")
    expected_inputs = {"frontend/package-lock.json", "frontend/package.json", "backend/uv.lock", "backend/pyproject.toml"}
    inputs = report.get("inputs", {})
    if set(inputs) != expected_inputs:
        errors.append("Dependency audit input coverage is incomplete")
    for rel in expected_inputs:
        details = inputs.get(rel, {})
        try:
            if details.get("matches_audited_commit_ignoring_crlf") is not True:
                errors.append("Dependency input is not tied to the reviewed revision: " + rel)
            if normalized_hash((root / rel).read_bytes()) != details.get("normalized_sha256"):
                errors.append("Dependency input changed since the audit: " + rel)
        except OSError:
            errors.append("Dependency input missing: " + rel)
    advisories = report.get("advisories", {})
    if advisories.get("status") != "pass" or advisories.get("errors") != [] or advisories.get("npm_bulk") != {}:
        errors.append("Dependency advisory checks failed or are incomplete")
    npm, python = report.get("npm", []), report.get("python", [])
    if not npm or not python:
        errors.append("Dependency artifact inventory is empty")
    for package in npm:
        if package.get("status") != "pass" or package.get("metadata_match") is not True or package.get("lock_integrity_verified_before_archive_parsing") is not True:
            errors.append("Unverified npm archive: " + str(package.get("name")))
        if package.get("install_hooks") != {} or package.get("archive", {}).get("findings") != []:
            errors.append("npm archive has unresolved hooks/findings: " + str(package.get("name")))
    for package in python:
        if package.get("status") != "pass" or not package.get("artifacts"):
            errors.append("Unverified Python package: " + str(package.get("name")))
        for artifact in package.get("artifacts", []):
            if artifact.get("status") != "pass" or artifact.get("metadata_match") is not True or artifact.get("lock_integrity_verified_before_archive_parsing") is not True or artifact.get("archive", {}).get("findings") != []:
                errors.append("Unverified Python artifact: " + str(artifact.get("url")))
    osv = advisories.get("osv", [])
    expected_queries = len(npm) + len(python) + len(report.get("embedded_npm_components", []))
    if len(osv) != expected_queries or any(q.get("result", {}).get("vulns") for q in osv):
        errors.append("OSV coverage is incomplete or contains advisory matches")
    summary = report.get("summary", {})
    actual = {
        "npm_lock_locations": sum(len(p.get("lock_locations", [])) for p in npm),
        "npm_distinct_archives": len(npm), "python_packages": len(python),
        "python_artifacts": sum(len(p.get("artifacts", [])) for p in python),
        "additional_embedded_npm_versions": len(report.get("embedded_npm_components", [])),
    }
    if summary != actual:
        errors.append("Dependency report counts disagree with its inventory")
    errors += validate_dependency_coverage(root, report)
    return errors

def validate_dependency_coverage(root, report):
    """Compare every recorded identity, artifact and advisory query to its source."""
    errors = []
    try:
        lock = read_json(root / "frontend/package-lock.json")
        if lock.get("lockfileVersion") != 3 or not isinstance(lock.get("packages"), dict):
            raise ValueError("Unsupported npm lock inventory")
        expected_npm = {}
        for location, package in lock["packages"].items():
            if not location:
                continue
            if "node_modules/" not in location or package.get("link"):
                raise ValueError("Unreviewed npm lock location")
            name, version = location.rsplit("node_modules/", 1)[-1], package["version"]
            identity = (name, version)
            details = (package["resolved"], package["integrity"], package.get("hasInstallScript", False))
            if not details[0].startswith("https://registry.npmjs.org/") or not details[1].startswith("sha512-"):
                raise ValueError("Unreviewed npm artifact source or integrity")
            if identity in expected_npm:
                if expected_npm[identity]["details"] != details:
                    raise ValueError("Inconsistent duplicate npm lock identity")
                expected_npm[identity]["locations"].append(location)
            else:
                expected_npm[identity] = {"details": details, "locations": [location]}
        expected_npm_records = Counter(
            (name, version, *record["details"], tuple(sorted(record["locations"])))
            for (name, version), record in expected_npm.items())
        actual_npm_records = Counter(
            (p["name"], p["version"], p["url"], p["integrity"], p["lock_has_install_script"],
             tuple(sorted(p["lock_locations"]))) for p in report["npm"])
        if not expected_npm_records or actual_npm_records != expected_npm_records:
            errors.append("npm audit coverage differs from the complete lock inventory")

        # This is intentionally a restricted parser for the reviewed lock format.
        # Unsupported syntax blocks the gate instead of installing a TOML parser.
        expected_python = Counter()
        text = (root / "backend/uv.lock").read_text(encoding="utf-8-sig")
        for block in text.split("[[package]]")[1:]:
            fields = {}
            for field in ("name", "version", "source"):
                matches = re.findall(r"^" + field + r" = (.+)$", block, re.M)
                if len(matches) != 1:
                    raise ValueError("Unsupported Python lock identity")
                fields[field] = matches[0]
            name, version = json.loads(fields["name"]), json.loads(fields["version"])
            if fields["source"] == '{ virtual = "." }':
                continue
            if fields["source"] != '{ registry = "https://pypi.org/simple" }':
                raise ValueError("Unreviewed Python package source")
            pattern = r'\{ url = "([^"]+)", hash = "sha256:([a-f0-9]{64})", size = ([1-9][0-9]*), upload-time = "[^"]+" \}'
            artifacts = [(url, checksum, int(size)) for url, checksum, size in re.findall(pattern, block)]
            if not artifacts or len(artifacts) != block.count("{ url ="):
                raise ValueError("Incomplete or unsupported Python artifact inventory")
            if any(not url.startswith("https://files.pythonhosted.org/") for url, _, _ in artifacts):
                raise ValueError("Unreviewed Python artifact host")
            expected_python[(name, version, tuple(sorted(artifacts)))] += 1
        actual_python = Counter(
            (p["name"], p["version"], tuple(sorted((a["url"], a["sha256"], a["size"])
                                                for a in p["artifacts"])))
            for p in report["python"])
        if not expected_python or actual_python != expected_python:
            errors.append("Python audit coverage differs from the complete lock artifact inventory")

        known = set(expected_npm)
        embedded = {}
        for package in report["npm"]:
            archive = package["archive"]
            for component in archive.get("embedded_manifests", []) + archive.get("embedded_source_labels", []):
                identity = (component["name"], component["version"])
                if identity not in known:
                    embedded.setdefault(identity, []).append((package["name"], component.get("source", component.get("path"))))
        expected_embedded = Counter((name, version, tuple(sorted(evidence)))
                                    for (name, version), evidence in embedded.items())
        actual_embedded = Counter(
            (p["name"], p["version"], tuple(sorted((e["container_package"], e["path"]) for e in p["evidence"])))
            for p in report.get("embedded_npm_components", []))
        if actual_embedded != expected_embedded:
            errors.append("Embedded npm advisory inventory differs from archive inspection")

        expected_queries = Counter(("npm", name, version) for name, version in expected_npm)
        expected_queries.update(("npm", name, version) for name, version in embedded)
        expected_queries.update(("PyPI", name, version) for name, version, _ in expected_python)
        actual_queries = Counter()
        for record in report["advisories"]["osv"]:
            query = record["query"]
            if set(query) != {"package", "version"} or set(query["package"]) != {"name", "ecosystem"}:
                raise ValueError("Unsupported OSV query identity")
            actual_queries[(query["package"]["ecosystem"], query["package"]["name"], query["version"])] += 1
            if record.get("result") not in ({}, {"vulns": []}):
                errors.append("OSV response is missing, incomplete, or contains findings")
        if actual_queries != expected_queries:
            errors.append("OSV query identities differ from the full dependency inventory")
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        errors.append("Dependency coverage could not be established: " + str(exc))
    return errors

def validate_images(report, now):
    errors = []
    if report.get("schemaVersion") != 1:
        errors.append("Image review schema is unsupported")
    errors += fresh(report.get("reviewedAt"), "Image review", now)
    if report.get("buildApproved") is not False:
        errors.append("Static image evidence must not grant build authorization")
    if report.get("staticReviewStatus") != "pass" or report.get("gateStatus") != "static-remediation-plan-pass":
        errors.append("Image source remediation plan review has not passed")
    if report.get("patchesApplied") is not False or report.get("runtimeValidated") is not False:
        errors.append("Image evidence must preserve the unapplied, unexecuted patch-plan boundary")
    if report.get("targetPlatform") != PLATFORM:
        errors.append("Image review platform is not " + PLATFORM)
    images = report.get("images", {})
    if set(images) != {"node", "python"}:
        errors.append("Exactly the two reviewed runtime images are required")
    for name, image in images.items():
        if image.get("platform") != PLATFORM:
            errors.append(name + ": wrong image platform")
        if image.get("manifestAndConfigInspected") is not True or image.get("layerIntegrityVerified") is not True:
            errors.append(name + ": manifest/config/layers have not all been verified")
        if not isinstance(image.get("evidence"), list) or not image["evidence"]:
            errors.append(name + ": image evidence inventory is missing")
        digest = image.get("manifestDigest", "")
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest) or not image.get("immutableReference", "").endswith("@" + digest):
            errors.append(name + ": image reference is not pinned to its reviewed digest")
        allowed_status = {"node": {"reviewed-base-with-patch-plan-and-installer-replacement"},
                          "python": {"reviewed-base-with-patch-plan"}}
        if image.get("status") not in allowed_status.get(name, set()):
            errors.append(name + ": image static review is unresolved")
        if name == "node" and image.get("inheritedInstallerApproved") is not False:
            errors.append("node: inherited package managers must remain unapproved")
        for finding in image.get("packageFindings", []):
            if finding.get("status") != "addressed-in-source-plan":
                errors.append(name + ": unresolved package finding: " + str(finding.get("package")))
    blockers = report.get("blockers")
    if not isinstance(blockers, list):
        errors.append("Image blocker inventory is missing")
    else:
        for blocker in blockers:
            if blocker.get("status") != "addressed-in-source-plan":
                errors.append("Unresolved build blocker: " + str(blocker.get("id")))
    return errors

def validate_installer(report, now):
    """Check the exact reviewed distribution and complete advisory query identities."""
    errors = fresh(report.get("reviewedAt"), "Installer review", now)
    if report.get("schema") != 1 or report.get("name") != "pnpm" or report.get("version") != "11.29.1":
        errors.append("Installer identity differs from the reviewed upstream distribution")
    archive = report.get("archive", {})
    if (archive.get("url") != PNPM_URL or archive.get("sha256") != PNPM_SHA256
            or archive.get("integrity") != "sha512-wTrf2/a6mt25cUyk3JU4gZ1JwW7T8UL/HVCcJZ34JTePaISqbGc7DGfe1dCOfKXgUjk6TWOPcu85gUcpiYNscw=="
            or archive.get("bytes") != 5904604 or archive.get("memberCount") != 462
            or archive.get("rootDirectory") != "package"):
        errors.append("Installer archive identity or complete member inventory changed")
    if (archive.get("sha512VerifiedBeforeParsing") is not True or archive.get("findings") != []
            or archive.get("onlyRegularFilesAndDirectories") is not True or report.get("rootInstallHooks") != {}):
        errors.append("Installer archive review has unresolved integrity, path, or hook findings")
    if (report.get("bundleSha256") != "215cbcca634e59b0ffe1bcfb8b66f8c33bbcdc78f1ca3d901264a578f9f7cfc2"
            or report.get("cliPath") != "/opt/pnpm/bin/pnpm.mjs" or report.get("nodeEngine") != ">=22.13"):
        errors.append("Installer reviewed entrypoint or bundled source changed")
    if report.get("lockCompatibility", {}).get("frozenInvocation") != PNPM_INSTALL.removeprefix("RUN "):
        errors.append("Installer review does not cover the exact confined install invocation")
    if report.get("execution") != {"installerExecuted": False, "dependenciesInstalled": False, "buildExecuted": False}:
        errors.append("Installer evidence does not preserve the no-execution boundary")
    try:
        components = report["components"]
        expected = Counter((p["name"], p["version"]) for p in components)
        if report.get("componentCount") != 430 or len(components) != 430 or len(expected) != 430 or any(not p.get("evidence") for p in components):
            errors.append("Installer component inventory differs from the reviewed complete inventory")
        for name, versions in {"tar": ["8.0.2"], "glob": ["14.0.6"], "minimatch": ["11.0.12"], "tar-stream": ["3.2.2"]}.items():
            if report.get("parserVersions", {}).get(name) != versions or sorted(v for n, v in expected if n == name) != versions:
                errors.append("Installer parser identity differs from the reviewed fix: " + name)
        npm = report["advisories"]["npm"]
        errors += fresh(npm.get("queriedAt"), "Installer npm advisories", now)
        queries = Counter((name, version) for name, versions in npm["query"].items() for version in versions)
        if queries != expected or npm.get("result") != {}:
            errors.append("Installer npm advisory coverage is incomplete or contains findings")
        osv = report["advisories"]["osv"]
        errors += fresh(osv.get("observedAt"), "Installer OSV advisories", now)
        actual = Counter()
        for record in osv["results"]:
            query = record["query"]
            if set(query) != {"package", "version"} or set(query["package"]) != {"name", "ecosystem"} or query["package"]["ecosystem"] != "npm":
                raise ValueError("Unsupported installer OSV query")
            actual[(query["package"]["name"], query["version"])] += 1
            if record.get("result") not in ({}, {"vulns": []}):
                errors.append("Installer OSV advisory response is incomplete or contains findings")
        if actual != expected:
            errors.append("Installer OSV identities differ from the complete component inventory")
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        errors.append("Installer advisory coverage could not be established: " + str(exc))
    return errors

def validate_evidence_references(root, report, snapshot):
    errors = []
    files = snapshot.get("files", {})
    def visit(value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key == "evidence":
                    if not isinstance(child, list):
                        errors.append("Image evidence references are not a list")
                        continue
                    for name in child:
                        rel = "security/evidence/" + str(name)
                        try:
                            path = checked_path(root, rel)
                            if rel not in files or not path.is_file():
                                errors.append("Image proof is missing from reviewed inputs: " + rel)
                        except (OSError, ValueError) as exc:
                            errors.append(str(exc))
                else:
                    visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
    visit(report)
    return errors

def validate_python_wheel_plan(root, dependencies, now):
    """Bind the restricted installer to one audited wheel per locked package."""
    errors = []
    try:
        plan_path = root / "backend/wheel-install-plan.json"
        plan = read_json(plan_path)
        proof = read_json(root / "security/evidence/python-wheel-install-plan.json")
        errors += fresh(proof.get("reviewedAt"), "Python wheel plan", now)
        if (proof.get("schemaVersion") != 1 or proof.get("status") != "static-plan-pass"
                or any(proof.get(key) is not False for key in ("buildExecuted", "packagesInstalled", "runtimeValidated"))):
            errors.append("Python wheel evidence is incomplete or grants execution")
        if proof.get("plan") != plan:
            errors.append("Python wheel plan differs from its reviewed record")
        fields = {key: value for key, value in plan.items() if key != "packages"}
        if fields != {"schemaVersion": 1, "libc": "musl", "platform": "linux/amd64", "pythonVersion": "3.13",
                      "sitePackages": "/opt/venv/lib/python3.13/site-packages", "wheelDirectory": "/tmp/python-wheels"}:
            errors.append("Python wheel target or layout is unreviewed")
        expected_inputs = {"backend/install_wheels.py", "backend/pyproject.toml", "backend/uv.lock",
                           "backend/wheel-install-plan.json", "security/evidence/dependency-audit.json",
                           "security/tools/test_install_wheels.py"}
        if set(proof["inputs"]) != expected_inputs:
            errors.append("Python wheel proof input coverage is incomplete")
        for rel in expected_inputs:
            if normalized_hash(checked_path(root, rel).read_bytes()) != proof["inputs"].get(rel, {}).get("normalizedSha256"):
                errors.append("Python wheel proof input changed: " + rel)
        source = (root / "backend/install_wheels.py").read_text(encoding="utf-8-sig")
        assignments = [node.value.value for node in ast.parse(source).body
                       if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "PLAN_SHA256" for t in node.targets)
                       and isinstance(node.value, ast.Constant)]
        if assignments != [normalized_hash(plan_path.read_bytes())]:
            errors.append("Python installer does not bind the exact reviewed plan")
        audited = {(p["name"], p["version"]): p for p in dependencies["python"]}
        selected = Counter((p["name"], p["version"]) for p in plan["packages"])
        if len(dependencies["python"]) != 7 or len(audited) != 7 or selected != Counter({identity: 1 for identity in audited}):
            errors.append("Python wheel selection differs from the complete locked package inventory")
        expected_acceptance = []
        for item in plan["packages"]:
            identity = (item["name"], item["version"])
            filename = item["filename"]
            if (filename != item["url"].rsplit("/", 1)[-1] or "/" in filename or "\\" in filename
                    or not item["url"].startswith("https://files.pythonhosted.org/")):
                errors.append("Python wheel location is unreviewed")
            tags = ["cp313-cp313-musllinux_1_2_x86_64"] if item["name"] == "markupsafe" else ["py3-none-any"]
            if item["tags"] != tags or not filename.endswith("-" + tags[0] + ".whl"):
                errors.append("Python wheel tags are incompatible with the selected target")
            matches = [a for a in audited.get(identity, {}).get("artifacts", [])
                       if (a["url"], a["sha256"], a["size"]) == (item["url"], item["sha256"], item["size"])]
            if len(matches) != 1 or matches[0].get("status") != "pass":
                errors.append("Python wheel lacks an exact passed artifact audit: " + item["name"])
                continue
            archive = matches[0]["archive"]
            if (item["memberCount"], item["expandedBytes"]) != (archive["member_count"], archive["expanded_bytes"]):
                errors.append("Python wheel archive bounds differ from the audited artifact: " + item["name"])
            expected_acceptance.append({
                "name": item["name"], "version": item["version"], "filename": filename,
                "archiveSha256": item["sha256"], "archiveBytes": item["size"], "result": "accepted",
                "regularFileCount": archive["record_entries_verified"], "regularFileBytes": archive["expanded_bytes"],
            })
        acceptance = proof["parserOnlyAcceptance"]
        errors += fresh(acceptance.get("observedAt"), "Python wheel parser acceptance", now)
        if any(acceptance.get(key) is not False for key in ("buildExecuted", "packagesInstalled", "packageCodeExecuted", "runtimeValidated")):
            errors.append("Python wheel parser evidence claims execution")
        if (acceptance.get("installerNormalizedSha256") != normalized_hash((root / "backend/install_wheels.py").read_bytes())
                or acceptance.get("planSha256") != normalized_hash(plan_path.read_bytes())):
            errors.append("Python wheel parser acceptance uses different source or plan bytes")
        if (acceptance.get("results") != expected_acceptance or acceptance.get("artifactCount") != len(expected_acceptance)
                or acceptance.get("regularFileCount") != sum(item["regularFileCount"] for item in expected_acceptance)
                or acceptance.get("regularFileBytes") != sum(item["regularFileBytes"] for item in expected_acceptance)):
            errors.append("Python wheel parser acceptance coverage differs from the audited selection")
        closure = proof["dependencyClosure"]
        if (closure.get("result") != "pass" or Counter(closure.get("reachablePackages", [])) != Counter(p[0] for p in audited)
                or closure.get("rootSelectedVersion") != "3.1.3"):
            errors.append("Python wheel dependency closure is incomplete")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, SyntaxError) as exc:
        errors.append("Python wheel proof could not be established: " + str(exc))
    return errors

def validate_residual_advisories(root, images, snapshot, now):
    """Verify component removal independently of summary resolution flags."""
    rel = "security/tools/verify_musl_removal.py"
    path = checked_path(root, rel)
    data = path.read_bytes()
    if reviewed_hash(rel, data) != snapshot.get("files", {}).get(rel):
        return ["Component-removal verifier differs from its reviewed hash"]
    namespace = {"__name__": "_reviewed_musl_removal", "__file__": str(path)}
    exec(compile(data, str(path), "exec"), namespace)
    actual = namespace["verify"](root, images)
    if actual.get("status") != "pass" or actual.get("errors") != []:
        return ["glibc removal has not been established"] + actual.get("errors", [])
    recorded = read_json(root / "security/evidence/glibc-removal-review.json")
    errors = fresh(recorded.get("observedAt"), "Component removal", now)
    for key in ("schema", "status", "errors", "images", "inputs", "findings", "nativeCompatibility", "buildExecuted", "packagesInstalled", "runtimeValidated", "buildApproved"):
        if actual.get(key) != recorded.get(key):
            errors.append("Retained component-removal proof differs from independent verification: " + key)
    return errors

def validate_reviewed_image_metadata(root, report, snapshot):
    """Execute only the exact reviewed helper bytes after snapshot validation."""
    rel = "security/tools/verify_image_metadata.py"
    path = checked_path(root, rel)
    data = path.read_bytes()
    if reviewed_hash(rel, data) != snapshot.get("files", {}).get(rel):
        return ["Image metadata verifier differs from its reviewed hash"]
    namespace = {"__name__": "_reviewed_image_metadata", "__file__": str(path)}
    exec(compile(data, str(path), "exec"), namespace)
    return namespace["validate_image_metadata"](root, report)


def validate_runtime_advisory_plan(root, snapshot, now):
    """Replay raw advisory coverage and the exact unapplied upstream backport."""
    errors = []
    for name in ("verify_advisory_refresh.py", "verify_python_backport.py"):
        rel = "security/tools/" + name
        path = checked_path(root, rel)
        data = path.read_bytes()
        if reviewed_hash(rel, data) != snapshot.get("files", {}).get(rel):
            errors.append("Runtime advisory verifier differs from its reviewed hash: " + name)
            continue
        namespace = {"__name__": "_reviewed_" + name.removesuffix(".py"), "__file__": str(path)}
        exec(compile(data, str(path), "exec"), namespace)
        errors += namespace["verify"](root)
    capture = read_json(root / "security/evidence/advisory-refresh-2026-12-20.json")
    errors += fresh(capture.get("completedAt"), "Supplemental advisory refresh", now)
    plan = read_json(root / "security/evidence/python-backport-plan.json")
    errors += fresh(plan.get("reviewedAt"), "CPython backport plan", now)
    if plan.get("advisory") != "CVE-2026-124249" or plan.get("status") != "static-backport-plan":
        errors.append("CPython backport plan identity/status changed")
    if any(plan.get(key) is not False for key in ("patchesApplied", "runtimeValidated", "buildExecuted", "applicationCodeExecuted")):
        errors.append("CPython backport plan must not claim application or runtime validation")
    return errors

def validate_reviewed_patch_plan(root, images, snapshot, now):
    rel = "security/tools/verify_alpine_patch_plan.py"
    path = checked_path(root, rel)
    data = path.read_bytes()
    if reviewed_hash(rel, data) != snapshot.get("files", {}).get(rel):
        return ["Alpine patch verifier differs from its reviewed hash"]
    namespace = {"__name__": "_reviewed_alpine_patch_plan", "__file__": str(path)}
    exec(compile(data, str(path), "exec"), namespace)
    actual = namespace["verify"](root, images)
    if actual.get("status") != "pass" or actual.get("errors") != []:
        return ["Alpine patch closure has not passed"] + actual.get("errors", [])
    recorded = read_json(root / "security/evidence/alpine-patch-plan-verification.json")
    errors = fresh(recorded.get("observedAt"), "Alpine patch closure", now)
    for key in ("schemaVersion", "status", "errors", "images", "inputHashes", "packages", "patchesApplied", "runtimeValidated", "buildExecuted", "commandsExecuted"):
        if actual.get(key) != recorded.get(key):
            errors.append("Retained Alpine patch proof differs from independent verification: " + key)
    for name in ("alpine-patch-plan.json", "alpine-base-review.json", "alpine-runtime-compatibility.json",
                 "alpine-os-advisories.json", "alpine-osv-queries.json", "alpine-osv-advisories.json"):
        review = read_json(root / "security/evidence" / name)
        errors += fresh(review.get("observedAt", review.get("reviewedAt")), name, now)
    return errors

def validate_reviewed_frontend_lock(root, snapshot, now):
    """Recompute graph equivalence using only the snapshotted authored verifier."""
    rel = "security/tools/verify_frontend_lock.py"
    path = checked_path(root, rel)
    data = path.read_bytes()
    if reviewed_hash(rel, data) != snapshot.get("files", {}).get(rel):
        return ["Frontend graph verifier differs from its reviewed hash"]
    namespace = {"__name__": "_reviewed_frontend_lock", "__file__": str(path)}
    exec(compile(data, str(path), "exec"), namespace)
    actual = namespace["verify"](root)
    if actual.get("status") != "pass" or actual.get("errors") != []:
        return ["Frontend lock graph equivalence has not passed"] + actual.get("errors", [])
    recorded = read_json(root / "security/evidence/frontend-lock-verification.json")
    errors = fresh(recorded.get("observedAt"), "Frontend graph proof", now)
    if recorded.get("schema") != 1 or recorded.get("installationValidated") is not False or recorded.get("buildApproved") is not False:
        errors.append("Frontend graph proof must remain static and must not authorize execution")
    if any(recorded.get(key) != actual.get(key) for key in ("status", "errors", "counts", "inputs")):
        errors.append("Retained frontend graph proof disagrees with independent verification")
    configuration = read_json(root / "frontend/pnpm-workspace.yaml")
    if configuration != {"autoInstallPeers": False, "ignoreScripts": True, "ignorePnpmfile": True,
                          "shellEmulator": False, "nodeLinker": "isolated", "virtualStoreType": "project"}:
        errors.append("Frontend package-manager configuration differs from the confined reviewed settings")
    return errors

def positive_integer(value):
    if type(value) is int and value > 0:
        return value
    if isinstance(value, str) and re.fullmatch(r"[1-9][0-9]*", value):
        return int(value)
    return None

def validate_dockerfiles(root, report):
    errors = []
    images = report.get("images", {})
    repositories = {
        "node": {"node", "library/node", "docker.io/library/node"},
        "python": {"python", "library/python", "docker.io/library/python"},
    }
    def identify(reference):
        if "@" not in reference:
            return None
        name, digest = reference.rsplit("@", 1)
        repo = name.split(":", 1)[0]
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
            return None
        for key, allowed in repositories.items():
            if repo in allowed and digest == images.get(key, {}).get("manifestDigest"):
                return key
        return None
    expected_stages = {
        "frontend": [("node", "os-patched"), ("os-patched", "dependencies"), ("os-patched", "runtime")],
        "backend": [("python", "os-patched"), ("os-patched", "dependencies"), ("os-patched", "runtime")],
    }
    local_sources = {
        "frontend": {"package.json", "package-lock.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", "tsconfig.json", "index.html", "vite.config.ts", "src"},
        "backend": {"install_wheels.py", "wheel-install-plan.json", "main.py", "server", "tests"},
    }
    installs = {
        "frontend": PNPM_INSTALL,
        "backend": WHEEL_INSTALL,
    }
    guard = 'RUN test "$SECURITY_REVIEW" = "review-cleared"'
    approval = ["ARG SECURITY_REVIEW", guard]
    patch_commands = {}
    patch_downloads = {}
    plan = read_json(root / "security/evidence/alpine-patch-plan.json")
    for name, image in (("frontend", "node"), ("backend", "python")):
        packages = [plan["packages"][key] for key in plan["images"][image]["packageNames"]]
        patch_downloads[name] = ["ADD --checksum=sha256:" + p["sha256"] + " " + p["url"] + " /tmp/os-patches/" + p["filename"] for p in packages]
        transaction = "RUN --network=none apk add --no-network --no-cache --repositories-file /dev/null "
        transaction += " ".join("/tmp/os-patches/" + p["filename"] for p in packages)
        for package in packages:
            transaction += " && apk info --installed '" + package["name"] + "=" + package["version"] + "'"
        patch_commands[name] = transaction + " && rm -rf " + (REMOVE_INHERITED_PIP + " " if name == "backend" else "") + "/tmp/os-patches"
    wheels = read_json(root / "backend/wheel-install-plan.json")
    wheel_downloads = ["ADD --checksum=sha256:" + p["sha256"] + " --chmod=444 " + p["url"] + " /tmp/python-wheels/" + p["filename"] for p in wheels["packages"]]
    expected_recipe = {
        "frontend": {
            "dependencies": approval + [REMOVE_INHERITED_INSTALLERS, PNPM_ADD, PNPM_UNPACK,
                "ENV HOME=/tmp XDG_CACHE_HOME=/tmp/cache XDG_DATA_HOME=/tmp/data", "WORKDIR /app",
                "RUN chown 10001:10001 /app",
                "COPY --chown=10001:10001 package.json pnpm-lock.yaml pnpm-workspace.yaml ./",
                "USER 10001:10001", PNPM_INSTALL],
            "runtime": approval + [REMOVE_INHERITED_INSTALLERS, "ENV HOME=/tmp", "WORKDIR /app",
                "COPY --from=dependencies /app/node_modules ./node_modules",
                "COPY package.json package-lock.json tsconfig.json index.html vite.config.ts ./", "COPY src/ ./src/",
                "USER 10001:10001", "EXPOSE 5173", 'ENTRYPOINT ["node"]',
                'CMD ["node_modules/vite/bin/vite.js", "--host", "0.0.0.0", "--configLoader", "native"]'],
        },
        "backend": {
            "dependencies": approval + [
                "ENV PYTHONDONTWRITEBYTECODE=1 HOME=/tmp",
                "WORKDIR /app", "RUN mkdir /opt/venv && chown 10001:10001 /app /opt/venv && mkdir -m 755 /tmp/python-wheels",
                "COPY install_wheels.py /opt/install_wheels.py", "COPY wheel-install-plan.json /opt/wheel-install-plan.json",
                *wheel_downloads, "USER 10001:10001", installs["backend"]],
            "runtime": ["ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 FLASK_DEBUG=0 HOME=/tmp", "WORKDIR /app",
                "COPY --from=dependencies /opt/venv /opt/venv", "COPY main.py ./", "COPY server/ ./server/", "COPY tests/ ./tests/",
                "USER 10001:10001", "EXPOSE 8080",
                'CMD ["/opt/venv/bin/python", "-m", "flask", "--app", "main", "run", "--reload", "--no-debugger", "--without-threads", "--host", "0.0.0.0", "--port", "8080"]'],
        },
    }
    for name in ("frontend", "backend"):
        expected_recipe[name]["os-patched"] = ["ENV LANG=C.UTF-8 LC_ALL=C.UTF-8"] + approval + patch_downloads[name] + [patch_commands[name]]
    expected_recipe["backend"]["os-patched"] += [PYTHON_BACKPORT_ADD, PYTHON_BACKPORT_CLEANUP]
    for name in ("frontend", "backend"):
        text = (root / name / "Dockerfile").read_text(encoding="utf-8-sig")
        text = text.replace("\\\n", " ")
        lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        stages, stage_lines, aliases = [], {}, set()
        stage = None
        for line in lines:
            instruction = line.split(None, 1)[0].upper()
            if instruction == "FROM":
                match = re.fullmatch(r"FROM\s+(\S+)\s+AS\s+([A-Za-z][A-Za-z0-9_-]*)", line, flags=re.I)
                if not match:
                    errors.append(name + ": unreviewed FROM syntax")
                    continue
                image = match.group(1) if match.group(1) in aliases else identify(match.group(1))
                stage = match.group(2)
                if image is None:
                    errors.append(name + ": unpinned, unreviewed, or wrong-repository FROM")
                if stage in aliases:
                    errors.append(name + ": duplicate build stage")
                stages.append((image, stage))
                aliases.add(stage)
                stage_lines[stage] = []
                continue
            if stage is None:
                errors.append(name + ": unexpected instruction before reviewed FROM")
                continue
            stage_lines[stage].append(line)
            allowed_add = ((name == "frontend" and stage == "dependencies" and line == PNPM_ADD)
                           or (stage == "os-patched" and line in patch_downloads[name])
                           or (name == "backend" and stage == "os-patched" and line == PYTHON_BACKPORT_ADD)
                           or (name == "backend" and stage == "dependencies" and line in wheel_downloads))
            if instruction in {"SHELL", "ONBUILD"} or (instruction == "ADD" and not allowed_add):
                errors.append(name + ": unreviewed Dockerfile instruction: " + instruction)
            if instruction == "COPY":
                parts = shlex.split(line)
                source_stage = None
                while len(parts) > 1 and parts[1].startswith("--"):
                    option = parts.pop(1)
                    if option.startswith("--from="):
                        source_stage = option.split("=", 1)[1]
                    elif not option.startswith("--chown="):
                        errors.append(name + ": unreviewed COPY option")
                if source_stage:
                    if source_stage not in aliases and identify(source_stage) is None:
                        errors.append(name + ": unpinned or unreviewed external COPY image")
                else:
                    sources = [part.removeprefix("./").rstrip("/") for part in parts[1:-1]]
                    if not sources or any(source not in local_sources[name] for source in sources):
                        errors.append(name + ": broad or unreviewed local COPY source")
        if stages != expected_stages[name]:
            errors.append(name + ": build stages differ from reviewed images")
        # Exact logical instructions reject later overrides, extra environment,
        # hidden installation commands and COPY expansion. Whitespace inside
        # quoted values remains significant; only ENV continuation indentation
        # is normalized for the reviewed unquoted environment assignments.
        canonical = {alias: [" ".join(line.split()) if line.startswith(("ENV ", "RUN --network=none ")) else line for line in instructions]
                     for alias, instructions in stage_lines.items()}
        if canonical != expected_recipe[name]:
            errors.append(name + ": Dockerfile instructions differ from the complete reviewed recipe")
        dependency_lines = stage_lines.get("dependencies", [])
        expected_runs = {
            "frontend": {"dependencies": [guard, REMOVE_INHERITED_INSTALLERS, PNPM_UNPACK, "RUN chown 10001:10001 /app", PNPM_INSTALL],
                         "runtime": [guard, REMOVE_INHERITED_INSTALLERS]},
            "backend": {"dependencies": [guard, "RUN mkdir /opt/venv && chown 10001:10001 /app /opt/venv && mkdir -m 755 /tmp/python-wheels", installs["backend"]], "runtime": []},
        }
        expected_runs[name]["os-patched"] = [guard, patch_commands[name]]
        if name == "backend":
            expected_runs[name]["os-patched"].append(PYTHON_BACKPORT_CLEANUP)
        for alias, instructions in stage_lines.items():
            runs = [line for line in instructions if line.split(None, 1)[0].upper() == "RUN"]
            normalized_runs = [" ".join(line.split()) if line.startswith("RUN --network=none ") else line for line in runs]
            if normalized_runs != expected_runs[name].get(alias):
                errors.append(name + ": executable instructions differ from the reviewed recipe in stage " + alias)
            if not runs:
                continue
            if runs[0] != guard:
                errors.append(name + ": approval guard must precede every RUN in stage " + alias)
            if "ARG SECURITY_REVIEW" not in instructions or (guard in instructions and instructions.index("ARG SECURITY_REVIEW") > instructions.index(guard)):
                errors.append(name + ": approval argument is missing or occurs after the guard in stage " + alias)
        if dependency_lines.count(installs[name]) != 1:
            errors.append(name + ": exact scripts-disabled/locked-wheel install command is required")
        if name == "frontend":
            if dependency_lines.count(PNPM_ADD) != 1 or (PNPM_ADD in dependency_lines and PNPM_UNPACK in dependency_lines and dependency_lines.index(PNPM_ADD) > dependency_lines.index(PNPM_UNPACK)):
                errors.append("frontend: exact checksum-pinned installer download must precede extraction")
            if "COPY --chown=10001:10001 package.json pnpm-lock.yaml pnpm-workspace.yaml ./" not in dependency_lines:
                errors.append("frontend: exact reviewed pnpm inputs must be copied")
            runtime = stage_lines.get("runtime", [])
            if any(line.startswith("COPY --from=") and line != "COPY --from=dependencies /app/node_modules ./node_modules" for line in runtime):
                errors.append("frontend: runtime may only inherit the application node_modules from the dependency stage")
            if 'ENTRYPOINT ["node"]' not in runtime:
                errors.append("frontend: direct Node entrypoint is required")
        for line in lines:
            if re.search(r"\bnpm\s+(?:ci|install)\b|\buv\s+(?:sync|pip)\b|\bpnpm(?:\.mjs)?\s+(?:install|add)\b", line) and line != installs[name]:
                errors.append(name + ": unreviewed dependency installation command")
        if installs[name] in dependency_lines:
            prior = dependency_lines[:dependency_lines.index(installs[name])]
            users = [line for line in prior if line.startswith("USER ")]
            if not users or users[-1] != "USER 10001:10001":
                errors.append(name + ": dependency installation must run as the reviewed non-root user")
    return errors

def same_path(actual, expected):
    try:
        return Path(actual).resolve() == expected.resolve()
    except (TypeError, ValueError, OSError):
        return False

def validate_compose(config, root):
    errors = []
    if set(config) - {"name", "services", "networks", "x-local-service", "x-reviewed-build"}:
        errors.append("Unreviewed top-level Compose option")
    if config.get("name", "quilter-local") != "quilter-local":
        errors.append("Compose project identity changed")
    services = config.get("services", {})
    if set(services) != {"backend", "frontend"}:
        errors.append("Compose must contain only backend and frontend")
    for section in ("secrets", "configs", "volumes"):
        if config.get(section):
            errors.append("Unexpected Compose " + section)
    networks = config.get("networks", {})
    if set(networks) != {"local"} or networks.get("local", {}).get("internal") is not True:
        errors.append("Compose network must be exclusively internal")
    if networks.get("local", {}).get("external") or networks.get("local", {}).get("driver_opts"):
        errors.append("External or customized network access is forbidden")
    network = networks.get("local", {})
    if set(network) - {"name", "internal", "ipam"} or network.get("ipam", {}) != {} or network.get("name", "quilter-local_local") != "quilter-local_local":
        errors.append("Unreviewed local network configuration")
    allowed_service = {
        "build", "cap_drop", "cpus", "command", "depends_on", "entrypoint", "environment",
        "init", "logging", "mem_limit", "memswap_limit", "networks", "pids_limit", "platform",
        "ports", "read_only", "security_opt", "tmpfs", "user", "volumes",
    }
    mounts = {
        "backend": {"backend/main.py": "/app/main.py", "backend/server": "/app/server"},
        "frontend": {"frontend/src": "/app/src", "frontend/index.html": "/app/index.html", "frontend/vite.config.ts": "/app/vite.config.ts"},
    }
    for name in ("backend", "frontend"):
        s = services.get(name, {})
        for field in sorted(set(s) - allowed_service):
            errors.append(name + ": unreviewed Compose option: " + field)
        for field in ("command", "entrypoint"):
            if s.get(field) is not None:
                errors.append(name + ": forbidden Compose override: " + field)
        expected_dependencies = {"backend": {"condition": "service_started", "required": True}} if name == "frontend" else {}
        if s.get("depends_on", {}) != expected_dependencies:
            errors.append(name + ": unexpected service dependency configuration")
        if s.get("platform") != PLATFORM or str(s.get("user")) != "10001:10001":
            errors.append(name + ": must use the reviewed platform and non-root user")
        if s.get("read_only") is not True or s.get("init") is not True or set(s.get("cap_drop", [])) != {"ALL"}:
            errors.append(name + ": read-only/init/capability confinement is incomplete")
        if set(s.get("security_opt", [])) not in ({"no-new-privileges:true"}, {"no-new-privileges:true", "no-new-privileges=true"}, {"no-new-privileges=true"}):
            errors.append(name + ": no-new-privileges is required")
        memory = 512 * 1024 * 1024 if name == "backend" else 1024 * 1024 * 1024
        if positive_integer(s.get("mem_limit")) != memory or positive_integer(s.get("memswap_limit")) != memory or positive_integer(s.get("pids_limit")) != 128:
            errors.append(name + ": memory/swap/process limits changed")
        try:
            if float(s.get("cpus", 0)) != 1:
                errors.append(name + ": CPU limit changed")
        except (ValueError, TypeError):
            errors.append(name + ": invalid CPU limit")
        if s.get("networks", {}) != {"local": None}:
            errors.append(name + ": unexpected network attachment")
        expected_env = {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
        if name == "frontend":
            expected_env["BACKEND_URL"] = "http://backend:8080"
        if s.get("environment", {}) != expected_env:
            errors.append(name + ": unexpected runtime environment")
        if s.get("logging") != {"driver": "json-file", "options": {"max-size": "5m", "max-file": "2"}}:
            errors.append(name + ": bounded logging policy changed")
        size = "32m" if name == "backend" else "128m"
        expected_tmp = {"/tmp:rw,noexec,nosuid,nodev,size=" + size + ",mode=1777"}
        if set(s.get("tmpfs", [])) != expected_tmp:
            errors.append(name + ": bounded temporary filesystem policy changed")
        port = 8080 if name == "backend" else 5173
        ports = s.get("ports", [])
        if len(ports) != 1 or ports[0].get("host_ip") != "127.0.0.1" or str(ports[0].get("published")) != str(port) or ports[0].get("target") != port or ports[0].get("protocol") != "tcp":
            errors.append(name + ": only the expected loopback port may be published")
        if any(set(p) - {"host_ip", "published", "target", "protocol", "mode"} or p.get("mode", "ingress") != "ingress" for p in ports):
            errors.append(name + ": unreviewed published-port option")
        build = s.get("build", {})
        if set(build) - {"context", "dockerfile", "args", "platforms"}:
            errors.append(name + ": unreviewed build option")
        if not same_path(build.get("context"), root / name) or build.get("dockerfile", "Dockerfile") != "Dockerfile":
            errors.append(name + ": unexpected build context or Dockerfile")
        if build.get("args") != {"SECURITY_REVIEW": SENTINEL}:
            errors.append(name + ": unexpected build argument")
        if build.get("platforms", [PLATFORM]) != [PLATFORM]:
            errors.append(name + ": unexpected build platform")
        found = {}
        for mount in s.get("volumes", []):
            if not isinstance(mount, dict) or mount.get("type") != "bind" or mount.get("read_only") is not True or mount.get("bind", {}).get("create_host_path") is not False:
                errors.append(name + ": every source mount must be an existing read-only bind")
                continue
            source = mount.get("source")
            matching = [rel for rel in mounts[name] if same_path(source, root / rel)]
            if len(matching) != 1 or mount.get("target") != mounts[name].get(matching[0] if matching else ""):
                errors.append(name + ": unexpected host-source mount")
            elif matching[0] in found:
                errors.append(name + ": duplicate host-source mount")
            else:
                found[matching[0]] = mount["target"]
            if set(mount) - {"type", "source", "target", "read_only", "bind", "consistency"}:
                errors.append(name + ": unexpected mount options")
            if set(mount.get("bind", {})) - {"create_host_path"}:
                errors.append(name + ": unexpected bind options")
        if found != mounts[name]:
            errors.append(name + ": exact reviewed source mounts are required")
    return errors

def compose_config(root):
    # Fixed install locations avoid finding a repository-local executable via PATH.
    candidates = [Path(r"C:\Program Files\Docker\Docker\resources\cli-plugins\docker-compose.exe")] if os.name == "nt" else [Path("/usr/bin/docker"), Path("/usr/local/bin/docker")]
    docker = next((p for p in candidates if p.is_file() and not is_reparse(p)), None)
    if docker is None:
        raise RuntimeError("Trusted Compose/Docker CLI was not found; config was not inspected")
    # Invoke the installed Windows Compose binary directly: plugin discovery depends
    # on ambient environment that this check deliberately does not inherit.
    command_prefix = [str(docker)] if os.name == "nt" else [str(docker), "compose"]
    allowed = {"SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATHEXT", "COMSPEC"}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    env["PATH"] = str(docker.parent) + os.pathsep + (r"C:\Windows\System32" if os.name == "nt" else "/usr/bin:/bin")
    env["QUILTER_BUILD_APPROVAL"] = SENTINEL
    # An empty CLI configuration prevents reading credentials or user CLI plugins.
    with tempfile.TemporaryDirectory(prefix="quilter-compose-config-") as empty_config:
        env["DOCKER_CONFIG"] = empty_config
        command = command_prefix + ["--project-directory", str(root),
                   "--env-file", str(root / "security/empty.env"),
                   "-f", str(root / "docker-compose.yml"), "config", "--format", "json"]
        result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=45, check=False)
    if result.returncode:
        raise RuntimeError("Compose config inspection failed: " + result.stderr.strip()[:2000])
    return json.loads(result.stdout)

def evaluate(root, snapshot, dependencies, images, config, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    errors = validate_snapshot(root, snapshot, now)
    if not errors:
        errors += validate_reviewed_image_metadata(root, images, snapshot)
        errors += validate_reviewed_frontend_lock(root, snapshot, now)
        errors += validate_reviewed_patch_plan(root, images, snapshot, now)
        errors += validate_residual_advisories(root, images, snapshot, now)
        errors += validate_runtime_advisory_plan(root, snapshot, now)
    errors += validate_dependencies(root, dependencies, now)
    errors += validate_python_wheel_plan(root, dependencies, now)
    errors += validate_images(images, now)
    errors += validate_installer(read_json(root / "security/evidence/reviewed-installer.json"), now)
    errors += validate_evidence_references(root, images, snapshot)
    errors += validate_dockerfiles(root, images)
    errors += validate_compose(config, root)
    return errors

def preflight_result(errors):
    errors = list(dict.fromkeys(errors))
    return {"status": "blocked", "staticReviewPass": not errors, "buildExecuted": False,
            "buildApprovalGranted": False, "staticReviewBlockers": errors,
            "blockers": errors + [EXECUTION_BLOCKER],
            "note": "Static review is separate from execution authorization; this check never builds, starts containers, installs dependencies, or grants approval."}

def editable_source(name):
    """Paths eligible for saved-source review in the private Codespace."""
    if re.fullmatch(r"backend/(main|server/\w+|tests/test_\w+)\.py", name):
        return True
    if name == "frontend/index.html":
        return True
    if not re.fullmatch(r"frontend/src/(?:[\w-]+/)*[\w-]+(?:\.[\w-]+)*\.(?:tsx?|jsx?|mjs|css|json)", name):
        return False
    return Path(name).name.lower() not in {
        "package.json", "package-lock.json", "tsconfig.json", "jsconfig.json"
    }


def main():
    errors = []
    try:
        snapshot = read_json(ROOT / "security/evidence/reviewed-inputs.json")
        # The launcher supplies only the source edits reviewed for this commit.
        # Keep the committed evidence, freshness checks and all other inputs intact.
        if sys.argv[1:2] == ["--source-inputs"]:
            record = ROOT / ".git/quilter-source-review"
            if (len(sys.argv) != 3 or record.is_symlink() or
                    record.read_text() != hashlib.sha256(sys.argv[2].encode()).hexdigest()):
                raise ValueError("Source inputs differ from the local review")
            _, edits = json.loads(sys.argv[2])
            for name, digest in edits.items():
                if not editable_source(name):
                    raise ValueError("Invalid source review path")
                snapshot["files"][name] = digest
        dependencies = read_json(ROOT / "security/evidence/dependency-audit.json")
        images = read_json(ROOT / "security/evidence/reviewed-images.json")
        installer = read_json(ROOT / "security/evidence/reviewed-installer.json")
        now = dt.datetime.now(dt.timezone.utc)
        snapshot_errors = validate_snapshot(ROOT, snapshot, now)
        errors += snapshot_errors
        errors += validate_dependencies(ROOT, dependencies, now)
        errors += validate_python_wheel_plan(ROOT, dependencies, now)
        errors += validate_images(images, now)
        errors += validate_installer(installer, now)
        errors += validate_evidence_references(ROOT, images, snapshot)
        errors += validate_dockerfiles(ROOT, images)
        # Never render changed Compose: include/extends/env_file can read outside it.
        if snapshot_errors:
            errors.append("Compose rendering skipped because reviewed input hashes failed")
        else:
            errors += validate_reviewed_image_metadata(ROOT, images, snapshot)
            errors += validate_reviewed_frontend_lock(ROOT, snapshot, now)
            errors += validate_reviewed_patch_plan(ROOT, images, snapshot, now)
            errors += validate_residual_advisories(ROOT, images, snapshot, now)
            errors += validate_runtime_advisory_plan(ROOT, snapshot, now)
            # Blocked image approval does not prevent reading the unchanged reviewed config.
            errors += validate_compose(compose_config(ROOT), ROOT)
        # Detect input changes that occurred during config inspection.
        errors += validate_snapshot(ROOT, snapshot, now)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, subprocess.SubprocessError) as exc:
        errors.append("Preflight could not establish safety: " + str(exc))
    print(json.dumps(preflight_result(errors), indent=2))
    return 1

if __name__ == "__main__":
    sys.exit(main())
