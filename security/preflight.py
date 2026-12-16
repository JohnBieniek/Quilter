"""Fail-closed static safety gate. This program never builds or starts anything."""
from __future__ import annotations

import datetime as dt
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
IGNORED_APP_DIRS = {"backend/.venv", "frontend/node_modules", "frontend/dist"}
REQUIRED_INPUTS = {
    "docker-compose.yml", "backend/Dockerfile", "frontend/Dockerfile",
    "backend/.dockerignore", "frontend/.dockerignore", "backend/main.py",
    "backend/server/__init__.py", "backend/pyproject.toml", "backend/uv.lock",
    "frontend/package.json", "frontend/package-lock.json",
    "frontend/vite.config.ts", "security/empty.env", "security/preflight.py",
    "security/tools/audit_dependencies.py", "security/tools/test_preflight.py",
    "security/evidence/dependency-audit.json", "security/evidence/reviewed-images.json",
}

def normalized_hash(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()

def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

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
            elif normalized_hash(path.read_bytes()) != expected:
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
    return errors

def validate_images(report, now):
    errors = []
    if report.get("schemaVersion") != 1:
        errors.append("Image review schema is unsupported")
    errors += fresh(report.get("reviewedAt"), "Image review", now)
    if report.get("buildApproved") is not True or report.get("gateStatus") != "approved":
        errors.append("Image/tool review has not approved a build")
    if report.get("targetPlatform") != PLATFORM:
        errors.append("Image review platform is not " + PLATFORM)
    images = report.get("images", {})
    if set(images) != {"node", "python", "uv"}:
        errors.append("All three reviewed images are required")
    for name, image in images.items():
        if image.get("platform") != PLATFORM:
            errors.append(name + ": wrong image platform")
        if image.get("manifestAndConfigInspected") is not True or image.get("layerIntegrityVerified") is not True:
            errors.append(name + ": manifest/config/layers have not all been verified")
        digest = image.get("manifestDigest", "")
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest) or not image.get("immutableReference", "").endswith("@" + digest):
            errors.append(name + ": image reference is not pinned to its reviewed digest")
        if image.get("status") not in ("approved", "pass"):
            errors.append(name + ": image approval is unresolved")
        for finding in image.get("packageFindings", []):
            if finding.get("status") != "resolved":
                errors.append(name + ": unresolved package finding: " + str(finding.get("package")))
    blockers = report.get("blockers")
    if not isinstance(blockers, list):
        errors.append("Image blocker inventory is missing")
    else:
        for blocker in blockers:
            if blocker.get("status") != "resolved":
                errors.append("Unresolved build blocker: " + str(blocker.get("id")))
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
        "uv": {"ghcr.io/astral-sh/uv"},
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
        "frontend": [("node", "dependencies"), ("node", "runtime")],
        "backend": [("uv", "uv"), ("python", "dependencies"), ("python", "runtime")],
    }
    local_sources = {
        "frontend": {"package.json", "package-lock.json", "tsconfig.json", "index.html", "vite.config.ts", "src"},
        "backend": {"pyproject.toml", "uv.lock", "main.py", "server", "tests"},
    }
    installs = {
        "frontend": "RUN npm ci --ignore-scripts --no-audit --no-fund",
        "backend": "RUN uv sync --locked --no-build --no-dev",
    }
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
                image = identify(match.group(1))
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
            if instruction == "ADD":
                errors.append(name + ": ADD is not permitted")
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
        dependency_lines = stage_lines.get("dependencies", [])
        run_lines = [line for line in dependency_lines if line.startswith("RUN ")]
        guard = 'RUN test "$SECURITY_REVIEW" = "review-cleared"'
        if not run_lines or run_lines[0] != guard:
            errors.append(name + ": approval guard must precede every dependency-stage RUN")
        if "ARG SECURITY_REVIEW" not in dependency_lines or (guard in dependency_lines and dependency_lines.index("ARG SECURITY_REVIEW") > dependency_lines.index(guard)):
            errors.append(name + ": approval argument is missing or occurs after the guard")
        if dependency_lines.count(installs[name]) != 1:
            errors.append(name + ": exact scripts-disabled/locked-wheel install command is required")
        for line in lines:
            if re.search(r"\bnpm\s+(?:ci|install)\b|\buv\s+(?:sync|pip)\b", line) and line != installs[name]:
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
    forbidden = (
        "privileged", "cap_add", "devices", "device_cgroup_rules", "device_requests",
        "volumes_from", "network_mode", "pid", "ipc", "uts", "userns_mode",
        "extra_hosts", "group_add", "external_links", "links", "secrets", "configs",
        "credential_spec", "develop", "use_api_socket", "post_start", "pre_stop",
        "command", "entrypoint", "env_file", "image", "sysctls",
    )
    mounts = {
        "backend": {"backend/main.py": "/app/main.py", "backend/server": "/app/server"},
        "frontend": {"frontend/src": "/app/src", "frontend/index.html": "/app/index.html", "frontend/vite.config.ts": "/app/vite.config.ts"},
    }
    for name in ("backend", "frontend"):
        s = services.get(name, {})
        for field in forbidden:
            if s.get(field):
                errors.append(name + ": forbidden Compose override: " + field)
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
        if set(s.get("networks", {})) != {"local"}:
            errors.append(name + ": unexpected network attachment")
        expected_env = {"BACKEND_URL": "http://backend:8080"} if name == "frontend" else {}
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
    errors += validate_dependencies(root, dependencies, now)
    errors += validate_images(images, now)
    errors += validate_evidence_references(root, images, snapshot)
    errors += validate_dockerfiles(root, images)
    errors += validate_compose(config, root)
    return errors

def main():
    errors = []
    try:
        snapshot = read_json(ROOT / "security/evidence/reviewed-inputs.json")
        dependencies = read_json(ROOT / "security/evidence/dependency-audit.json")
        images = read_json(ROOT / "security/evidence/reviewed-images.json")
        now = dt.datetime.now(dt.timezone.utc)
        snapshot_errors = validate_snapshot(ROOT, snapshot, now)
        errors += snapshot_errors
        errors += validate_dependencies(ROOT, dependencies, now)
        errors += validate_images(images, now)
        errors += validate_evidence_references(ROOT, images, snapshot)
        errors += validate_dockerfiles(ROOT, images)
        # Never render changed Compose: include/extends/env_file can read outside it.
        if snapshot_errors:
            errors.append("Compose rendering skipped because reviewed input hashes failed")
        else:
            # Blocked image approval does not prevent reading the unchanged reviewed config.
            errors += validate_compose(compose_config(ROOT), ROOT)
        # Detect input changes that occurred during config inspection.
        errors += validate_snapshot(ROOT, snapshot, now)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, subprocess.SubprocessError) as exc:
        errors.append("Preflight could not establish safety: " + str(exc))
    errors = list(dict.fromkeys(errors))
    print(json.dumps({"status": "blocked" if errors else "pass", "buildExecuted": False,
                      "buildApprovalGranted": False, "blockers": errors,
                      "note": "This static check never builds, starts containers, or grants approval."}, indent=2))
    return 1 if errors else 0

if __name__ == "__main__":
    sys.exit(main())
