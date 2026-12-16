"""Pure static gate regression checks. Never invokes Docker or application code."""
import copy
import contextlib
import io
import json
import datetime as dt
import hashlib
from pathlib import Path
import runpy
import tempfile
import unittest

gate = runpy.run_path(str(Path(__file__).resolve().parents[1] / "preflight.py"))
NOW = dt.datetime(2026, 12, 16, 12, tzinfo=dt.timezone.utc)

def images():
    digest = "sha256:" + "a" * 64
    return {
        "schemaVersion": 1, "reviewedAt": NOW.isoformat(),
        "buildApproved": True, "gateStatus": "approved", "targetPlatform": "linux/amd64",
        "blockers": [],
        "images": {name: {
            "platform": "linux/amd64", "manifestAndConfigInspected": True,
            "layerIntegrityVerified": True, "manifestDigest": digest,
            "immutableReference": name + "@" + digest, "status": "approved",
        } for name in ("node", "python", "uv")},
    }

def config(root):
    result = {"services": {}, "networks": {"local": {"internal": True}}}
    mounts = {
        "backend": {"backend/main.py": "/app/main.py", "backend/server": "/app/server"},
        "frontend": {"frontend/src": "/app/src", "frontend/index.html": "/app/index.html", "frontend/vite.config.ts": "/app/vite.config.ts"},
    }
    for name in ("backend", "frontend"):
        size = "32m" if name == "backend" else "128m"
        port = 8080 if name == "backend" else 5173
        memory = 512 * 1024 * 1024 if name == "backend" else 1024 * 1024 * 1024
        result["services"][name] = {
            "platform": "linux/amd64", "user": "10001:10001", "read_only": True,
            "init": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
            "mem_limit": memory, "memswap_limit": memory, "pids_limit": 128, "cpus": 1,
            "networks": {"local": None},
            "environment": {"BACKEND_URL": "http://backend:8080"} if name == "frontend" else {},
            "logging": {"driver": "json-file", "options": {"max-size": "5m", "max-file": "2"}},
            "tmpfs": ["/tmp:rw,noexec,nosuid,nodev,size=" + size + ",mode=1777"],
            "ports": [{"host_ip": "127.0.0.1", "published": str(port), "target": port, "protocol": "tcp"}],
            "build": {"context": str(root / name), "dockerfile": "Dockerfile", "args": {"SECURITY_REVIEW": gate["SENTINEL"]}},
            "volumes": [{"type": "bind", "source": str(root / rel), "target": target,
                         "read_only": True, "bind": {"create_host_path": False}}
                        for rel, target in mounts[name].items()],
        }
    return result

class PreflightTests(unittest.TestCase):
    def test_known_good_image_structure(self):
        self.assertEqual(gate["validate_images"](images(), NOW), [])

    def test_unresolved_images_or_layers_never_approve(self):
        for mutate in (
            lambda r: r.update(buildApproved=False),
            lambda r: r.update(gateStatus="blocked"),
            lambda r: r["images"]["uv"].update(layerIntegrityVerified=False),
            lambda r: r["images"]["node"].update(platform="linux/arm64"),
            lambda r: r["images"]["python"].update(immutableReference="python:latest"),
            lambda r: r["blockers"].append({"id": "npm-parser", "status": "unresolved"}),
            lambda r: r["images"]["node"].update(packageFindings=[{"package": "tar"}]),
        ):
            candidate = images()
            mutate(candidate)
            self.assertTrue(gate["validate_images"](candidate, NOW))

    def test_stale_or_future_evidence_is_blocked(self):
        self.assertTrue(gate["fresh"]((NOW - dt.timedelta(days=8)).isoformat(), "audit", NOW))
        self.assertTrue(gate["fresh"]((NOW + dt.timedelta(days=1)).isoformat(), "audit", NOW))
        self.assertTrue(gate["fresh"]("invalid", "audit", NOW))
        self.assertFalse(gate["fresh"](NOW.isoformat(), "audit", NOW))

    def test_snapshot_detects_drift_and_new_application_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = {}
            for rel in gate["REQUIRED_INPUTS"]:
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"reviewed\n")
                files[rel] = gate["normalized_hash"](path.read_bytes())
            snapshot = {"schema": 1, "reviewedAt": NOW.isoformat(), "files": files}
            self.assertEqual(gate["validate_snapshot"](root, snapshot, NOW), [])
            (root / "frontend/.env").write_text("SECRET=not-real")
            self.assertTrue(any("Unreviewed application file" in e for e in gate["validate_snapshot"](root, snapshot, NOW)))
            (root / "backend/main.py").write_text("changed")
            self.assertTrue(any("Reviewed input changed" in e for e in gate["validate_snapshot"](root, snapshot, NOW)))

    def test_snapshot_rejects_escaping_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                gate["checked_path"](Path(directory), "../outside")
            with self.assertRaises(ValueError):
                gate["checked_path"](Path(directory), "C:/outside")

    def test_good_rendered_compose(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(gate["validate_compose"](config(root), root), [])

    def test_compose_expansion_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mutations = (
                lambda c: c["services"]["frontend"]["ports"][0].update(host_ip="0.0.0.0"),
                lambda c: c["services"]["frontend"]["volumes"][0].update(read_only=False),
                lambda c: c["services"]["frontend"]["volumes"][0].update(source=str(root.parent)),
                lambda c: c["services"]["backend"].update(privileged=True),
                lambda c: c["services"]["backend"].update(user="root"),
                lambda c: c["services"]["backend"].update(network_mode="host"),
                lambda c: c["services"]["backend"].update(use_api_socket=True),
                lambda c: c["services"]["backend"].update(mem_limit=0),
                lambda c: c["services"]["backend"]["build"].update(ssh=["default"]),
                lambda c: c["services"]["backend"]["build"].update(secrets=["token"]),
                lambda c: c["services"]["frontend"]["environment"].update(BACKEND_URL="https://unreviewed.example"),
                lambda c: c["networks"]["local"].update(internal=False),
            )
            for mutate in mutations:
                candidate = config(root)
                mutate(candidate)
                self.assertTrue(gate["validate_compose"](candidate, root))

    def test_dependency_report_without_proof_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertTrue(gate["validate_dependencies"](Path(directory), {"schema": 1, "status": "pass"}, NOW))

    def test_json_duplicate_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.json"
            path.write_text('{"status":"blocked","status":"pass"}')
            with self.assertRaises(ValueError):
                gate["read_json"](path)

    def test_compose_memory_accepts_decimal_strings_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            candidate = config(root)
            for service in candidate["services"].values():
                service["mem_limit"] = str(service["mem_limit"])
                service["memswap_limit"] = str(service["memswap_limit"])
            self.assertEqual(gate["validate_compose"](candidate, root), [])
            for invalid in ("512m", "-1", "0", "536870912.0", True):
                changed = copy.deepcopy(candidate)
                changed["services"]["backend"]["mem_limit"] = invalid
                self.assertTrue(gate["validate_compose"](changed, root))

    def test_nested_dependency_and_cache_dirs_are_not_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = {}
            for rel in gate["REQUIRED_INPUTS"]:
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"reviewed\n")
                files[rel] = gate["normalized_hash"](path.read_bytes())
            snapshot = {"schema": 1, "reviewedAt": NOW.isoformat(), "files": files}
            for rel in ("frontend/src/node_modules/evil.js", "backend/server/__pycache__/evil.pyc"):
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("unreviewed")
            errors = gate["validate_snapshot"](root, snapshot, NOW)
            self.assertTrue(any("frontend/src/node_modules/evil.js" in e for e in errors))
            self.assertTrue(any("backend/server/__pycache__/evil.pyc" in e for e in errors))
            for rel in ("frontend/node_modules/inert.txt", "frontend/dist/inert.txt", "backend/.venv/inert.txt"):
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("ignored install output")
            errors = gate["validate_snapshot"](root, snapshot, NOW)
            self.assertFalse(any("inert.txt" in e for e in errors))

    def test_dockerfile_references_and_install_guards(self):
        digest = "sha256:" + "a" * 64
        guard = 'ARG SECURITY_REVIEW\nRUN test "$SECURITY_REVIEW" = "review-cleared"\n'
        frontend = ("FROM node:reviewed@" + digest + " AS dependencies\n" + guard +
                    "COPY package.json package-lock.json ./\nUSER 10001:10001\n"
                    "RUN npm ci --ignore-scripts --no-audit --no-fund\n"
                    "FROM node:reviewed@" + digest + " AS runtime\n"
                    "COPY --from=dependencies /app/node_modules ./node_modules\nCOPY src/ ./src/\n")
        backend = ("FROM ghcr.io/astral-sh/uv:reviewed@" + digest + " AS uv\n"
                   "FROM python:reviewed@" + digest + " AS dependencies\n" + guard +
                   "COPY --from=uv /uv /usr/local/bin/uv\nCOPY pyproject.toml uv.lock ./\n"
                   "USER 10001:10001\nRUN uv sync --locked --no-build --no-dev\n"
                   "FROM python:reviewed@" + digest + " AS runtime\n"
                   "COPY --from=dependencies /opt/venv /opt/venv\nCOPY server/ ./server/\n")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, content in (("frontend", frontend), ("backend", backend)):
                (root / name).mkdir()
                (root / name / "Dockerfile").write_text(content)
            self.assertEqual(gate["validate_dockerfiles"](root, images()), [])
            for bad in (
                frontend.replace("node:reviewed@" + digest, "node:latest"),
                frontend.replace("node:reviewed@", "evil.example/node:reviewed@"),
                frontend.replace("--from=dependencies", "--from=evil.example/unreviewed:latest"),
                frontend.replace("--ignore-scripts ", ""),
                frontend.replace("COPY src/ ./src/", "COPY . ."),
                frontend.replace(guard, ""),
                frontend.replace(guard, "RUN echo premature\n" + guard),
            ):
                (root / "frontend/Dockerfile").write_text(bad)
                self.assertTrue(gate["validate_dockerfiles"](root, images()))
            (root / "frontend/Dockerfile").write_text(frontend)
            (root / "backend/Dockerfile").write_text(backend.replace("--no-build ", ""))
            self.assertTrue(gate["validate_dockerfiles"](root, images()))

    def test_snapshot_drift_prevents_compose_rendering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for rel in gate["REQUIRED_INPUTS"]:
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("reviewed")
            (root / "security/evidence/dependency-audit.json").write_text(json.dumps({"schema": 1, "status": "pass"}))
            (root / "security/evidence/reviewed-images.json").write_text(json.dumps(images()))
            files = {rel: gate["normalized_hash"]((root / rel).read_bytes()) for rel in gate["REQUIRED_INPUTS"]}
            snapshot = {"schema": 1, "reviewedAt": NOW.isoformat(), "files": files}
            (root / "security/evidence/reviewed-inputs.json").write_text(json.dumps(snapshot))
            (root / "docker-compose.yml").write_text("include: https://unreviewed.example")
            globals_ = gate["main"].__globals__
            old_root, old_compose = globals_["ROOT"], globals_["compose_config"]
            def forbidden_render(_):
                self.fail("Compose rendered despite snapshot drift")
            try:
                globals_["ROOT"], globals_["compose_config"] = root, forbidden_render
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(gate["main"](), 1)
                self.assertIn("Compose rendering skipped", output.getvalue())
            finally:
                globals_["ROOT"], globals_["compose_config"] = old_root, old_compose

    def test_referenced_image_proof_must_be_snapshotted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = images()
            report["images"]["node"]["evidence"] = ["layers.json"]
            self.assertTrue(gate["validate_evidence_references"](root, report, {"files": {}}))
            path = root / "security/evidence/layers.json"
            path.parent.mkdir(parents=True)
            path.write_text("{}")
            snapshot = {"files": {"security/evidence/layers.json": gate["normalized_hash"](path.read_bytes())}}
            self.assertEqual(gate["validate_evidence_references"](root, report, snapshot), [])

    def test_walk_error_blocks_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "backend").mkdir()
            (root / "frontend").mkdir()
            globals_ = gate["validate_snapshot"].__globals__
            original = globals_["os"].walk
            def failed_walk(path, **kwargs):
                kwargs["onerror"](PermissionError("unreadable source directory"))
                return iter(())
            try:
                globals_["os"].walk = failed_walk
                errors = gate["validate_snapshot"](root, {"schema": 1, "reviewedAt": NOW.isoformat(), "files": {}}, NOW)
                self.assertTrue(any("Cannot inventory" in error for error in errors))
            finally:
                globals_["os"].walk = original

if __name__ == "__main__":
    unittest.main()
