"""Pure static gate regression checks. Never invokes Docker or application code."""
import copy
import contextlib
import io
import json
import datetime as dt
import hashlib
import re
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
        "buildApproved": False, "gateStatus": "static-remediation-plan-pass", "staticReviewStatus": "pass",
        "patchesApplied": False, "runtimeValidated": False, "targetPlatform": "linux/amd64",
        "blockers": [],
        "images": {name: {
            "platform": "linux/amd64", "manifestAndConfigInspected": True,
            "layerIntegrityVerified": True, "manifestDigest": digest,
            "immutableReference": name + "@" + digest,
            "status": {"node": "reviewed-base-with-patch-plan-and-installer-replacement", "python": "reviewed-base-with-patch-plan", "uv": "approved"}[name],
            "inheritedInstallerApproved": False,
            "evidence": [name + "-amd64-manifest.json"],
        } for name in ("node", "python")},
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
            "environment": {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", **({"BACKEND_URL": "http://backend:8080"} if name == "frontend" else {})},
            "logging": {"driver": "json-file", "options": {"max-size": "5m", "max-file": "2"}},
            "tmpfs": ["/tmp:rw,noexec,nosuid,nodev,size=" + size + ",mode=1777"],
            "ports": [{"host_ip": "127.0.0.1", "published": str(port), "target": port, "protocol": "tcp"}],
            "build": {"context": str(root / name), "dockerfile": "Dockerfile", "args": {"SECURITY_REVIEW": gate["SENTINEL"]}},
            "volumes": [{"type": "bind", "source": str(root / rel), "target": target,
                         "read_only": True, "bind": {"create_host_path": False}}
                        for rel, target in mounts[name].items()],
        }
        if name == "frontend":
            result["services"][name]["depends_on"] = {"backend": {"condition": "service_started", "required": True}}
    return result

class PreflightTests(unittest.TestCase):
    def test_saved_source_scope(self):
        for name in ("frontend/src/pages/home/Home.tsx", "frontend/src/App.tsx",
                     "frontend/src/pages/demo/demo.css", "frontend/index.html",
                     "backend/tests/test_demo.py", "backend/server/__init__.py"):
            self.assertTrue(gate["editable_source"](name), name)
        for name in ("backend/install_wheels.py", "backend/Dockerfile",
                     "frontend/vite.config.ts", "frontend/src/lib/package.json",
                     "frontend/src/../vite.config.ts", "frontend/package.json",
                     "security/remote_dev.py", "docker-compose.yml", "backend/.env"):
            self.assertFalse(gate["editable_source"](name), name)


    def test_known_good_image_structure(self):
        self.assertEqual(gate["validate_images"](images(), NOW), [])

    def test_static_success_never_grants_execution(self):
        result = gate["preflight_result"]([])
        self.assertTrue(result["staticReviewPass"])
        self.assertEqual(result["status"], "blocked")
        self.assertFalse(result["buildApprovalGranted"])
        self.assertFalse(result["buildExecuted"])
        self.assertEqual(result["blockers"], [gate["EXECUTION_BLOCKER"]])
        result = gate["preflight_result"](["incomplete proof", "incomplete proof"])
        self.assertFalse(result["staticReviewPass"])
        self.assertEqual(result["staticReviewBlockers"], ["incomplete proof"])

    def test_changed_component_removal_helper_is_not_executed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rel = "security/tools/verify_musl_removal.py"
            path = root / rel
            path.parent.mkdir(parents=True)
            path.write_bytes(b"def verify(root, images):\n    return {'status': 'fail', 'errors': ['glibc present']}\n")
            snapshot = {"files": {rel: gate["reviewed_hash"](rel, path.read_bytes())}}
            self.assertIn("glibc present", gate["validate_residual_advisories"](root, {}, snapshot, NOW))
            path.write_bytes(b"raise RuntimeError('Unreviewed helper executed')\n")
            self.assertEqual(gate["validate_residual_advisories"](root, {}, snapshot, NOW),
                             ["Component-removal verifier differs from its reviewed hash"])

    def test_installer_exact_identity_and_complete_advisories(self):
        root = Path(__file__).resolve().parents[2]
        original = gate["read_json"](root / "security/evidence/reviewed-installer.json")
        now = dt.datetime.fromisoformat(original["reviewedAt"])
        self.assertEqual(gate["validate_installer"](original, now), [])
        for mutate in (
            lambda r: r["archive"].update(sha256="b" * 64),
            lambda r: r["archive"].update(findings=["unsafe member"]),
            lambda r: r["archive"].update(sha512VerifiedBeforeParsing=False),
            lambda r: r["archive"].update(onlyRegularFilesAndDirectories=False),
            lambda r: r["components"].pop(),
            lambda r: r["components"].__setitem__(1, copy.deepcopy(r["components"][0])),
            lambda r: r["advisories"]["npm"].update(result={"tar": {"severity": "high"}}),
            lambda r: r["advisories"]["npm"]["query"].pop("tar"),
            lambda r: r["advisories"]["osv"]["results"].pop(),
            lambda r: r["advisories"]["osv"]["results"][0].update(result={"next_page_token": "incomplete"}),
            lambda r: r["advisories"]["osv"]["results"][0].pop("result"),
            lambda r: r["lockCompatibility"].update(frozenInvocation="pnpm install"),
            lambda r: r["execution"].update(installerExecuted=True),
        ):
            report = copy.deepcopy(original)
            mutate(report)
            self.assertTrue(gate["validate_installer"](report, now))

    def test_unresolved_images_or_layers_never_approve(self):
        for mutate in (
            lambda r: r.update(buildApproved=True),
            lambda r: r.update(gateStatus="blocked"),
            lambda r: r.update(staticReviewStatus="blocked"),
            lambda r: r.update(patchesApplied=True),
            lambda r: r.update(runtimeValidated=True),
            lambda r: r["images"]["node"].update(inheritedInstallerApproved=True),
            lambda r: r["images"]["node"].update(layerIntegrityVerified=False),
            lambda r: r["images"]["node"].update(platform="linux/arm64"),
            lambda r: r["images"]["python"].update(immutableReference="python:latest"),
            lambda r: r["blockers"].append({"id": "npm-parser", "status": "unresolved"}),
            lambda r: r["images"]["node"].update(packageFindings=[{"package": "tar"}]),
            lambda r: r["images"]["node"].update(evidence=[]),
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

    def test_snapshot_preserves_raw_evidence_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = {}
            raw_paths = {"security/evidence/node-dpkg-status.txt", "security/evidence/bookworm-InRelease",
                         "security/evidence/node-amd64-apk-installed.txt",
                         "security/evidence/node-amd64-manifest.json", "security/evidence/node-amd64-config.json",
                         "security/evidence/node-index.json"}
            for rel in gate["REQUIRED_INPUTS"] | raw_paths:
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"reviewed\n")
                files[rel] = gate["reviewed_hash"](rel, path.read_bytes())
            snapshot = {"schema": 1, "reviewedAt": NOW.isoformat(), "files": files}
            self.assertEqual(gate["validate_snapshot"](root, snapshot, NOW), [])
            for rel in raw_paths:
                (root / rel).write_bytes(b"reviewed\r\n")
                self.assertTrue(any("Reviewed input changed: " + rel == error
                                    for error in gate["validate_snapshot"](root, snapshot, NOW)))
                (root / rel).write_bytes(b"reviewed\n")
            (root / "backend/main.py").write_bytes(b"reviewed\r\n")
            self.assertEqual(gate["validate_snapshot"](root, snapshot, NOW), [])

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

    def test_dependency_coverage_matches_checked_in_locks(self):
        root = Path(__file__).resolve().parents[2]
        report = gate["read_json"](root / "security/evidence/dependency-audit.json")
        self.assertEqual(gate["validate_dependency_coverage"](root, report), [])

    def test_dependency_identity_and_query_omissions_are_rejected(self):
        root = Path(__file__).resolve().parents[2]
        original = gate["read_json"](root / "security/evidence/dependency-audit.json")
        mutations = (
            lambda r: r["npm"].pop(),
            lambda r: r["npm"].append(copy.deepcopy(r["npm"][0])),
            lambda r: r["npm"][0].update(lock_locations=[]),
            lambda r: r["npm"][0].update(version="unreviewed"),
            lambda r: r["python"].pop(),
            lambda r: r["python"][0]["artifacts"].pop(),
            lambda r: r["python"][0]["artifacts"][0].update(sha256="f" * 64),
            lambda r: r["python"][0]["artifacts"][0].update(size=1),
            lambda r: r.update(embedded_npm_components=[]),
            lambda r: r["advisories"]["osv"].__setitem__(1, copy.deepcopy(r["advisories"]["osv"][0])),
            lambda r: r["advisories"]["osv"][0].pop("result"),
            lambda r: r["advisories"]["osv"][0].update(result={"next_page_token": "unread"}),
        )
        for mutate in mutations:
            candidate = copy.deepcopy(original)
            mutate(candidate)
            self.assertTrue(gate["validate_dependency_coverage"](root, candidate))

    def test_self_consistent_truncated_report_is_rejected(self):
        root = Path(__file__).resolve().parents[2]
        report = gate["read_json"](root / "security/evidence/dependency-audit.json")
        report["npm"], report["python"], report["embedded_npm_components"] = report["npm"][:1], report["python"][:1], []
        report["advisories"]["osv"] = report["advisories"]["osv"][:2]
        report["summary"] = {
            "npm_lock_locations": sum(len(p["lock_locations"]) for p in report["npm"]),
            "npm_distinct_archives": len(report["npm"]), "python_packages": len(report["python"]),
            "python_artifacts": sum(len(p["artifacts"]) for p in report["python"]),
            "additional_embedded_npm_versions": len(report["embedded_npm_components"]),
        }
        self.assertTrue(gate["validate_dependency_coverage"](root, report))

    def test_compose_unknown_and_nested_options_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mutations = (
                lambda c: c.update(include=[]),
                lambda c: c["services"]["backend"].update(gpus="all"),
                lambda c: c["services"]["backend"].update(runtime="unreviewed"),
                lambda c: c["services"]["backend"].update(healthcheck={"test": ["CMD", "unreviewed"]}),
                lambda c: c["services"]["backend"].update(deploy={"resources": {"reservations": {"devices": [{"capabilities": ["gpu"]}]}}}),
                lambda c: c["services"]["backend"].update(command=[]),
                lambda c: c["services"]["backend"].update(entrypoint=""),
                lambda c: c["services"]["backend"]["networks"].update(local={"aliases": ["unreviewed"]}),
                lambda c: c["services"]["backend"]["ports"][0].update(mode="host"),
                lambda c: c["services"]["backend"]["ports"][0].update(unreviewed=True),
                lambda c: c["networks"]["local"].update(driver="host"),
                lambda c: c["networks"]["local"].update(ipam={"config": [{"subnet": "unreviewed"}]}),
                lambda c: c["services"]["frontend"]["depends_on"]["backend"].update(required=False),
            )
            for mutate in mutations:
                candidate = config(root)
                mutate(candidate)
                self.assertTrue(gate["validate_compose"](candidate, root))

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
        repository = Path(__file__).resolve().parents[2]
        def fixture(name):
            text = (repository / name / "Dockerfile").read_text(encoding="utf-8")
            return re.sub(r"(?m)^(FROM [^@\n]+)@sha256:[a-f0-9]{64}", lambda match: match[1] + "@" + digest, text)
        frontend, backend = fixture("frontend"), fixture("backend")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, content in (("frontend", frontend), ("backend", backend)):
                (root / name).mkdir()
                (root / name / "Dockerfile").write_text(content)
            (root / "security/evidence").mkdir(parents=True)
            rel = "security/evidence/alpine-patch-plan.json"
            (root / rel).write_bytes((repository / rel).read_bytes())
            rel = "backend/wheel-install-plan.json"
            (root / rel).write_bytes((repository / rel).read_bytes())
            self.assertEqual(gate["validate_dockerfiles"](root, images()), [])
            for bad in (
                frontend.replace("node:24.24.0-alpine3.25@" + digest, "node:latest"),
                frontend.replace("node:24.24.0-alpine3.25@", "evil.example/node@"),
                frontend.replace("FROM os-patched AS runtime", "FROM node:24.24.0-alpine3.25@" + digest + " AS runtime"),
                frontend.replace("RUN --network=none apk", "RUN apk"),
                frontend.replace("ENV LANG=C.UTF-8 LC_ALL=C.UTF-8", "ENV LANG=C.UTF-8 LC_ALL=unreviewed"),
                frontend.replace("apk add --no-network", "apk add --allow-untrusted --no-network"),
                frontend.replace("--repositories-file /dev/null ", ""),
                frontend.replace("apk info --installed 'busybox=1.38.0-r13'", "true"),
                frontend.replace("--from=dependencies", "--from=evil.example/unreviewed:latest"),
                frontend.replace("--ignore-scripts ", ""),
                frontend.replace("--ignore-pnpmfile ", ""),
                frontend.replace("--config.runtime=false ", ""),
                frontend.replace("--pm-on-fail=ignore ", ""),
                frontend.replace(gate["PNPM_SHA256"], "b" * 64),
                frontend.replace(gate["PNPM_ADD"] + "\n", ""),
                frontend.replace(gate["REMOVE_INHERITED_INSTALLERS"], "RUN echo removed"),
                frontend.replace("/app/node_modules ./node_modules", "/opt/pnpm /opt/pnpm"),
                frontend + '\nENTRYPOINT ["sh"]\n',
                frontend + '\nENV NODE_OPTIONS=--require=unreviewed.js\n',
                frontend + '\nCMD ["npm", "install"]\n',
                frontend.replace("COPY src/ ./src/", "COPY . ."),
                frontend.replace(guard, ""),
                frontend.replace(guard, "RUN echo premature\n" + guard),
                frontend.replace(" AS runtime\n", " AS runtime\nRUN echo premature\n"),
                frontend.replace(" AS runtime\n", " AS runtime\nrun echo premature\n"),
                frontend.replace(guard, 'SHELL ["/bin/sh", "-c", "unreviewed"]\n' + guard),
            ):
                (root / "frontend/Dockerfile").write_text(bad)
                self.assertTrue(gate["validate_dockerfiles"](root, images()))
            (root / "frontend/Dockerfile").write_text(frontend)
            for bad in (
                backend.replace("--without-pip ", ""),
                backend.replace("--chmod=444 ", ""),
                backend.replace("RUN --network=none python", "RUN python"),
                backend.replace(gate["REMOVE_INHERITED_PIP"] + " ", ""),
                backend.replace(gate["PYTHON_BACKPORT_ADD"] + "\n", ""),
                backend.replace(gate["PYTHON_BACKPORT_CLEANUP"] + "\n", ""),
                backend.replace('"-m", "flask"', '"-m", "pip"'),
            ):
                (root / "backend/Dockerfile").write_text(bad)
                self.assertTrue(gate["validate_dockerfiles"](root, images()))
            (root / "backend/Dockerfile").write_text(backend)
            (root / "frontend/Dockerfile").write_text(frontend.replace(" AS runtime\n", " AS runtime\n" + guard + "RUN echo reviewed\n"))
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
            (root / "security/evidence/reviewed-installer.json").write_text("{}")
            (root / "security/evidence/alpine-patch-plan.json").write_text(json.dumps({
                "packages": {}, "images": {name: {"packageNames": []} for name in ("node", "python")}}))
            (root / "backend/wheel-install-plan.json").write_text('{"packages": []}')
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

    def test_changed_metadata_helper_is_not_executed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rel = "security/tools/verify_image_metadata.py"
            path = root / rel
            path.parent.mkdir(parents=True)
            path.write_bytes(b"def validate_image_metadata(root, report):\n    return []\ndef validate_os_review(root, report):\n    return []\n")
            snapshot = {"files": {rel: gate["reviewed_hash"](rel, path.read_bytes())}}
            self.assertEqual(gate["validate_reviewed_image_metadata"](root, {}, snapshot), [])
            path.write_bytes(b"raise RuntimeError('Unreviewed helper executed')\n")
            self.assertEqual(gate["validate_reviewed_image_metadata"](root, {}, snapshot),
                             ["Image metadata verifier differs from its reviewed hash"])

    def test_changed_frontend_helper_is_not_executed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rel = "security/tools/verify_frontend_lock.py"
            path = root / rel
            path.parent.mkdir(parents=True)
            path.write_bytes(b"def verify(root):\n    return {'status': 'fail', 'errors': ['static mismatch']}\n")
            snapshot = {"files": {rel: gate["reviewed_hash"](rel, path.read_bytes())}}
            self.assertIn("static mismatch", gate["validate_reviewed_frontend_lock"](root, snapshot, NOW))
            path.write_bytes(b"raise RuntimeError('Unreviewed helper executed')\n")
            self.assertEqual(gate["validate_reviewed_frontend_lock"](root, snapshot, NOW),
                             ["Frontend graph verifier differs from its reviewed hash"])

    def test_changed_patch_helper_is_not_executed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rel = "security/tools/verify_alpine_patch_plan.py"
            path = root / rel
            path.parent.mkdir(parents=True)
            path.write_bytes(b"def verify(root, images):\n    return {'status': 'blocked', 'errors': ['closure mismatch']}\n")
            snapshot = {"files": {rel: gate["reviewed_hash"](rel, path.read_bytes())}}
            self.assertIn("closure mismatch", gate["validate_reviewed_patch_plan"](root, {}, snapshot, NOW))
            path.write_bytes(b"raise RuntimeError('Unreviewed helper executed')\n")
            self.assertEqual(gate["validate_reviewed_patch_plan"](root, {}, snapshot, NOW),
                             ["Alpine patch verifier differs from its reviewed hash"])

    def test_graph_and_confined_configuration_are_recomputed(self):
        repository = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = ("security/tools/verify_frontend_lock.py", "frontend/package.json", "frontend/package-lock.json",
                     "frontend/pnpm-lock.yaml", "frontend/pnpm-workspace.yaml", "security/evidence/frontend-lock-verification.json")
            for rel in paths:
                destination = root / rel
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes((repository / rel).read_bytes())
            helper = paths[0]
            snapshot = {"files": {helper: gate["reviewed_hash"](helper, (root / helper).read_bytes())}}
            record = gate["read_json"](root / paths[-1])
            now = dt.datetime.fromisoformat(record["observedAt"])
            self.assertEqual(gate["validate_reviewed_frontend_lock"](root, snapshot, now), [])
            workspace = gate["read_json"](root / "frontend/pnpm-workspace.yaml")
            workspace["configDependencies"] = {"unreviewed": "latest"}
            (root / "frontend/pnpm-workspace.yaml").write_text(json.dumps(workspace))
            self.assertTrue(gate["validate_reviewed_frontend_lock"](root, snapshot, now))
            (root / "frontend/pnpm-workspace.yaml").write_bytes((repository / "frontend/pnpm-workspace.yaml").read_bytes())
            record["counts"]["artifacts"] -= 1
            (root / paths[-1]).write_text(json.dumps(record))
            self.assertTrue(gate["validate_reviewed_frontend_lock"](root, snapshot, now))
            (root / paths[-1]).write_bytes((repository / paths[-1]).read_bytes())
            lock = gate["read_json"](root / "frontend/pnpm-lock.yaml")
            first = next(iter(lock["packages"].values()))
            first["resolution"]["integrity"] = "sha512-unreviewed"
            (root / "frontend/pnpm-lock.yaml").write_text(json.dumps(lock))
            self.assertTrue(gate["validate_reviewed_frontend_lock"](root, snapshot, now))

    def test_referenced_image_proof_must_be_snapshotted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = images()
            for image in report["images"].values():
                image["evidence"] = ["layers.json"]
            self.assertTrue(gate["validate_evidence_references"](root, report, {"files": {}}))
            path = root / "security/evidence/layers.json"
            path.parent.mkdir(parents=True)
            path.write_text("{}")
            snapshot = {"files": {"security/evidence/layers.json": gate["normalized_hash"](path.read_bytes())}}
            self.assertEqual(gate["validate_evidence_references"](root, report, snapshot), [])

    @contextlib.contextmanager
    def wheel_plan_fixture(self):
        repository = Path(__file__).resolve().parents[2]
        proof_rel = "security/evidence/python-wheel-install-plan.json"
        proof = gate["read_json"](repository / proof_rel)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for rel in (*proof["inputs"], proof_rel):
                destination = root / rel
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes((repository / rel).read_bytes())
            dependencies = gate["read_json"](root / "security/evidence/dependency-audit.json")
            now = dt.datetime.fromisoformat(proof["parserOnlyAcceptance"]["observedAt"])
            self.assertEqual(gate["validate_python_wheel_plan"](root, dependencies, now), [])
            yield root, dependencies, proof, now

    def write_wheel_proof(self, root, proof):
        (root / "security/evidence/python-wheel-install-plan.json").write_text(json.dumps(proof), encoding="utf-8")

    def bind_changed_wheel_plan(self, root, proof, plan):
        """Reseal test metadata so mutations exercise semantic checks, not drift."""
        plan_path = root / "backend/wheel-install-plan.json"
        plan_path.write_text(json.dumps(plan), encoding="utf-8")
        plan_hash = gate["normalized_hash"](plan_path.read_bytes())
        source_path = root / "backend/install_wheels.py"
        source = re.sub(r'PLAN_SHA256 = "[a-f0-9]{64}"', 'PLAN_SHA256 = "' + plan_hash + '"', source_path.read_text())
        source_path.write_text(source, encoding="utf-8")
        proof["plan"] = copy.deepcopy(plan)
        for rel in ("backend/install_wheels.py", "backend/wheel-install-plan.json"):
            proof["inputs"][rel]["normalizedSha256"] = gate["normalized_hash"]((root / rel).read_bytes())
        proof["parserOnlyAcceptance"]["installerNormalizedSha256"] = proof["inputs"]["backend/install_wheels.py"]["normalizedSha256"]
        proof["parserOnlyAcceptance"]["planSha256"] = plan_hash
        self.write_wheel_proof(root, proof)

    def test_wheel_plan_accepts_exact_retained_static_proof(self):
        with self.wheel_plan_fixture() as (root, dependencies, proof, now):
            self.assertEqual(len(proof["plan"]["packages"]), 7)
            self.assertEqual(proof["parserOnlyAcceptance"]["regularFileCount"], 179)
            self.assertEqual(gate["validate_python_wheel_plan"](root, dependencies, now), [])

    def test_wheel_plan_rejects_changed_artifacts_even_with_refreshed_plan_pin(self):
        cases = (
            ("sha256", "f" * 64, "exact passed artifact audit"),
            ("version", "99.9.9", "complete locked package inventory"),
            ("size", 1, "exact passed artifact audit"),
            ("tags", ["py2-none-any"], "tags are incompatible"),
            ("memberCount", 1, "archive bounds differ"),
        )
        for field, value, diagnostic in cases:
            with self.subTest(field=field), self.wheel_plan_fixture() as (root, dependencies, proof, now):
                plan = copy.deepcopy(proof["plan"])
                plan["packages"][0][field] = value
                self.bind_changed_wheel_plan(root, proof, plan)
                errors = gate["validate_python_wheel_plan"](root, dependencies, now)
                self.assertTrue(any(diagnostic in error for error in errors), errors)

    def test_wheel_plan_rejects_omitted_extra_and_duplicate_packages(self):
        for mutation in ("omitted", "extra", "duplicate", "duplicate-audit"):
            with self.subTest(mutation=mutation), self.wheel_plan_fixture() as (root, dependencies, proof, now):
                plan = copy.deepcopy(proof["plan"])
                if mutation == "omitted":
                    plan["packages"].pop()
                elif mutation == "extra":
                    extra = copy.deepcopy(plan["packages"][0])
                    extra["name"] = "unreviewed"
                    plan["packages"].append(extra)
                elif mutation == "duplicate":
                    plan["packages"].append(copy.deepcopy(plan["packages"][0]))
                else:
                    dependencies["python"].append(copy.deepcopy(dependencies["python"][0]))
                self.bind_changed_wheel_plan(root, proof, plan)
                errors = gate["validate_python_wheel_plan"](root, dependencies, now)
                self.assertTrue(any("complete locked package inventory" in error for error in errors), errors)

    def test_wheel_plan_rejects_stale_source_and_plan_pins(self):
        for mutation in ("source", "plan-pin", "parser-source", "parser-plan"):
            with self.subTest(mutation=mutation), self.wheel_plan_fixture() as (root, dependencies, proof, now):
                source_path = root / "backend/install_wheels.py"
                if mutation == "source":
                    source_path.write_text(source_path.read_text() + "\n# unreviewed change\n", encoding="utf-8")
                    diagnostic = "proof input changed"
                elif mutation == "plan-pin":
                    source_path.write_text(re.sub(r'PLAN_SHA256 = "[a-f0-9]{64}"', 'PLAN_SHA256 = "' + "f" * 64 + '"', source_path.read_text()), encoding="utf-8")
                    proof["inputs"]["backend/install_wheels.py"]["normalizedSha256"] = gate["normalized_hash"](source_path.read_bytes())
                    self.write_wheel_proof(root, proof)
                    diagnostic = "does not bind the exact reviewed plan"
                else:
                    field = "installerNormalizedSha256" if mutation == "parser-source" else "planSha256"
                    proof["parserOnlyAcceptance"][field] = "f" * 64
                    self.write_wheel_proof(root, proof)
                    diagnostic = "different source or plan bytes"
                errors = gate["validate_python_wheel_plan"](root, dependencies, now)
                self.assertTrue(any(diagnostic in error for error in errors), errors)

    def test_wheel_plan_rejects_execution_claims_and_missing_flags(self):
        for section, fields in ((None, ("buildExecuted", "packagesInstalled", "runtimeValidated")),
                                ("parserOnlyAcceptance", ("buildExecuted", "packagesInstalled", "packageCodeExecuted", "runtimeValidated"))):
            for field in fields:
                for value in (True, None):
                    with self.subTest(section=section, field=field, value=value), self.wheel_plan_fixture() as (root, dependencies, proof, now):
                        target = proof if section is None else proof[section]
                        if value is None:
                            target.pop(field)
                        else:
                            target[field] = value
                        self.write_wheel_proof(root, proof)
                        errors = gate["validate_python_wheel_plan"](root, dependencies, now)
                        self.assertTrue(any("execution" in error for error in errors), errors)

    def test_wheel_plan_rejects_incomplete_parser_and_dependency_closure_records(self):
        for mutation in ("parser-omitted", "parser-hash", "parser-count", "parser-bytes", "closure-omitted", "closure-duplicate"):
            with self.subTest(mutation=mutation), self.wheel_plan_fixture() as (root, dependencies, proof, now):
                acceptance = proof["parserOnlyAcceptance"]
                if mutation == "parser-omitted":
                    acceptance["results"].pop()
                elif mutation == "parser-hash":
                    acceptance["results"][0]["archiveSha256"] = "f" * 64
                elif mutation == "parser-count":
                    acceptance["regularFileCount"] -= 1
                elif mutation == "parser-bytes":
                    acceptance["regularFileBytes"] -= 1
                elif mutation == "closure-omitted":
                    proof["dependencyClosure"]["reachablePackages"].pop()
                else:
                    proof["dependencyClosure"]["reachablePackages"].append("flask")
                self.write_wheel_proof(root, proof)
                errors = gate["validate_python_wheel_plan"](root, dependencies, now)
                diagnostic = "parser acceptance coverage" if mutation.startswith("parser-") else "dependency closure is incomplete"
                self.assertTrue(any(diagnostic in error for error in errors), errors)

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
