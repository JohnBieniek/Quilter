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

    def test_residual_findings_cannot_be_cleared_by_wrapper_flags(self):
        repository = Path(__file__).resolve().parents[2]
        original = gate["read_json"](repository / "security/evidence/debian-residual-advisories.json")
        wrapper = gate["read_json"](repository / "security/evidence/reviewed-images.json")
        now = dt.datetime.fromisoformat(original["findings"][0]["observedAt"])
        expected = {"Unresolved build blocker: " + f["id"] for f in original["findings"]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "security/evidence/debian-residual-advisories.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(original))
            self.assertEqual(set(gate["validate_residual_advisories"](root, wrapper, now)), expected)
            cleared = copy.deepcopy(wrapper)
            cleared["blockers"] = []
            errors = gate["validate_residual_advisories"](root, cleared, now)
            self.assertTrue(expected.issubset(errors))
            self.assertTrue(any("omitted" in error for error in errors))
            for mutate in (lambda r: r["findings"].pop(),
                           lambda r: r["findings"][0].update(status="addressed-in-source-plan"),
                           lambda r: r["findings"][0]["releases"]["bookworm (security)"].update(status="fixed")):
                changed = copy.deepcopy(original)
                mutate(changed)
                path.write_text(json.dumps(changed))
                errors = gate["validate_residual_advisories"](root, wrapper, now)
                self.assertTrue(expected.issubset(errors))
                self.assertGreater(len(errors), len(expected))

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
            lambda r: r["images"]["uv"].update(layerIntegrityVerified=False),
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
            for suite in ("bookworm", "trixie"):
                rel = "security/evidence/" + suite + "-patch-controls.json"
                (root / rel).write_bytes((repository / rel).read_bytes())
            self.assertEqual(gate["validate_dockerfiles"](root, images()), [])
            for bad in (
                frontend.replace("node:24.24.0-bookworm-slim@" + digest, "node:latest"),
                frontend.replace("node:24.24.0-bookworm-slim@", "evil.example/node@"),
                frontend.replace("FROM os-patched AS runtime", "FROM node:24.24.0-bookworm-slim@" + digest + " AS runtime"),
                frontend.replace("RUN --network=none export", "RUN export"),
                frontend.replace("ENV LANG=C.UTF-8 LC_ALL=C.UTF-8", "ENV LANG=C.UTF-8 LC_ALL=unreviewed"),
                frontend.replace("dpkg --configure --pending", "dpkg --configure --pending || true"),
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
            (root / "backend/Dockerfile").write_text(backend.replace("--no-build ", ""))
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
            for suite in ("bookworm", "trixie"):
                (root / "security/evidence" / (suite + "-patch-controls.json")).write_text('{"packages": []}')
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
            rel = "security/tools/verify_debian_patch_plan.py"
            path = root / rel
            path.parent.mkdir(parents=True)
            path.write_bytes(b"def verify(root):\n    return {'status': 'blocked', 'errors': ['closure mismatch']}\n")
            snapshot = {"files": {rel: gate["reviewed_hash"](rel, path.read_bytes())}}
            self.assertIn("closure mismatch", gate["validate_reviewed_patch_plan"](root, {}, snapshot, NOW))
            path.write_bytes(b"raise RuntimeError('Unreviewed helper executed')\n")
            self.assertEqual(gate["validate_reviewed_patch_plan"](root, {}, snapshot, NOW),
                             ["Debian patch verifier differs from its reviewed hash"])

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
