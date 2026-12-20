"""Bounded acceptance checks for the authorized remote Quilter containers only."""

import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile


ROOT = Path("/workspaces/safety-work")
CODESPACE = "quilter-g47g5944r53vgqp"
REPORT = Path("/tmp/quilter-runtime-verification.json")
BUILD_LOG = Path("/tmp/quilter-remote-build.log")
PROJECT = "quilter-local"
PATCH_HASHES = {
    "/bin/busybox": "93c69241638bb5507938c9c6c60be12edfdc47aa94ed4292fb77264fb4ca140d",
    "/usr/bin/ssl_client": "8b23a9dbfea3da8c6da65b93c0fc6d979a82245c17c40d8fbf94d531263b98b4",
}
PYTHON_HASHES = {
    "/usr/lib/libsqlite3.so.3.54.1": "2a0a9f55c43f4f1d1f6021a951ca02653690264352e7a0ff4d80fbe85da3ecca",
    "/usr/local/lib/python3.13/http/cookiejar.py": "d88db01f53951c92be73570dc4005907349ec5da4a34f4beeaf808ed87dc5909",
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def read_json(path):
    require(path.is_file() and not path.is_symlink(), "Missing or linked input: " + str(path))
    require(path.stat().st_size <= 8 * 1024 * 1024, "Oversized JSON input")
    return json.loads(path.read_text(encoding="utf-8-sig"))


def remote_guard():
    require(sys.platform == "linux" and os.environ.get("CODESPACES") == "true",
            "Refusing execution outside Linux Codespaces")
    require(Path.cwd().resolve() == ROOT and ROOT.resolve() == ROOT,
            "Run from the exact remote checkout /workspaces/safety-work")
    name = os.environ.get("CODESPACE_NAME")
    if not name:
        name = read_json(Path("/workspaces/.codespaces/shared/environment-variables.json")).get("CODESPACE_NAME")
    require(name == CODESPACE, "This is not the authorized Codespace")
    require(os.environ.get("GITHUB_REPOSITORY", "JohnBieniek/safety-work") == "JohnBieniek/safety-work",
            "Unexpected Codespace repository")


def build_result():
    require(BUILD_LOG.is_file() and not BUILD_LOG.is_symlink() and
            BUILD_LOG.stat().st_size <= 16 * 1024 * 1024, "Missing or oversized build log")
    raw = BUILD_LOG.read_text(encoding="utf-8")
    decoder = json.JSONDecoder()
    for match in reversed(list(re.finditer(r"(?m)^\{", raw))):
        try:
            value, end = decoder.raw_decode(raw[match.start():])
        except ValueError:
            continue
        if raw[match.start() + end:].strip():
            continue
        require(value.get("status") == "pass" and value.get("action") in {"build", "start"}
                and value.get("codespace") == CODESPACE
                and value.get("repository") == "JohnBieniek/safety-work"
                and value.get("localExecutionAuthorized") is False, "Build log did not record the authorized success")
        require(set(value.get("builtImageIds", {})) == {
            PROJECT + "-backend:latest", PROJECT + "-frontend:latest"}, "Build log lacks both image identities")
        return value
    raise RuntimeError("No final launcher JSON in the build log")


def main():
    remote_guard()  # Before subprocesses, network connections, or file writes.
    report = {"schemaVersion": 1, "status": "fail", "codespace": CODESPACE,
              "checks": [], "services": {}, "errors": [], "localExecution": False,
              "scope": "Existing remote containers only; no installation or image build by this verifier",
              "limits": ["Not proof of absence of vulnerabilities or container escapes",
                         "Public TCP probes cover selected IPv4 endpoints only; host bridge and other protocols are not proved isolated",
                         "HTTP, browser, reload/HMR, and cookiejar behavior regressions are separate checks"]}
    try:
        build = build_result()
        report["commit"] = build["commit"]
        require(not REPORT.is_symlink(), "Refusing a linked output report")
        with tempfile.TemporaryDirectory(prefix="quilter-runtime-cli-") as cli:
            env = {"PATH": "/usr/bin:/usr/local/bin:/bin", "HOME": cli,
                   "DOCKER_CONFIG": cli, "LANG": "C.UTF-8",
                   "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}

            def run(args, timeout=30):
                result = subprocess.run(args, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                        capture_output=True, text=True, timeout=timeout, check=False)
                require(result.returncode == 0, "Command failed: " + " ".join(args[:8]) +
                        "\n" + (result.stdout + result.stderr)[-6000:])
                return result.stdout + result.stderr

            docker = next((str(Path(d) / "docker") for d in ("/usr/bin", "/usr/local/bin")
                           if (Path(d) / "docker").is_file() and not (Path(d) / "docker").is_symlink()), None)
            require(docker is not None, "Trusted Docker executable unavailable")
            prefix = [docker, "--config", cli, "--host", "unix:///var/run/docker.sock"]

            def d(*args, timeout=30):
                return run(prefix + list(args), timeout)

            commit = run(["/usr/bin/git", "--no-optional-locks", "-c", "core.fsmonitor=false",
                          "-c", "core.hooksPath=/dev/null", "rev-parse", "HEAD"]).strip()
            require(commit == build["commit"], "Checkout differs from the built commit")
            require(not run(["/usr/bin/git", "--no-optional-locks", "-c", "core.fsmonitor=false",
                             "-c", "core.hooksPath=/dev/null", "status", "--porcelain", "--untracked-files=all"]).strip(),
                    "Checkout has unreviewed source edits")
            patch = read_json(ROOT / "security/evidence/alpine-patch-plan.json")
            containers = {}
            for service, image in (("backend", "python"), ("frontend", "node")):
                ids = d("ps", "-q", "--filter", "label=com.docker.compose.project=" + PROJECT,
                        "--filter", "label=com.docker.compose.service=" + service).split()
                require(len(ids) == 1, "Expected exactly one running " + service)
                container = json.loads(d("inspect", ids[0]))[0]
                cid = container["Id"]
                containers[service] = cid
                tag = PROJECT + "-" + service + ":latest"
                tagged = json.loads(d("image", "inspect", tag))[0]
                actual = json.loads(d("image", "inspect", container["Image"]))[0]
                require(tagged["Id"] == build["builtImageIds"][tag], "Built tag identity changed: " + service)
                require(actual["Id"] == tagged["Id"], "Container image mapping differs: " +
                        json.dumps({"container": container["Image"], "actual": actual["Id"], "tag": tagged["Id"]}))
                require(actual.get("Os") == "linux" and actual.get("Architecture") == "amd64", "Unexpected image platform")
                config, host = container["Config"], container["HostConfig"]
                require(container["State"]["Running"] and config["User"] == "10001:10001", "Unexpected runtime identity")
                require(host["ReadonlyRootfs"] and not host["Privileged"] and host.get("Init") is True, "Root filesystem/init/privilege controls differ")
                require(set(host.get("CapDrop") or []) == {"ALL"} and not host.get("CapAdd"), "Capabilities differ")
                require(set(host.get("SecurityOpt") or []) == {"no-new-privileges:true"}, "Security options differ")
                require(host["PidsLimit"] == 128 and host["NanoCpus"] == 1000000000, "CPU/PID limits differ")
                memory = (512 if service == "backend" else 1024) * 1024 * 1024
                require(host["Memory"] == memory and host["MemorySwap"] == memory, "Memory limits differ")
                port = "8080" if service == "backend" else "5173"
                require(host["PortBindings"] == {port + "/tcp": [{"HostIp": "127.0.0.1", "HostPort": port}]}, "Port exposure differs")
                require(set(container["NetworkSettings"]["Networks"]) == {PROJECT + "_local"}, "Unexpected network attachment")
                network = json.loads(d("network", "inspect", PROJECT + "_local"))[0]
                require(network["Internal"] is True and network["Driver"] == "bridge", "Network is not the internal bridge")
                expected_mounts = ({"/app/main.py": "backend/main.py", "/app/server": "backend/server"}
                                   if service == "backend" else {"/app/src": "frontend/src", "/app/index.html": "frontend/index.html", "/app/vite.config.ts": "frontend/vite.config.ts"})
                mounts = container["Mounts"]
                binds = {m["Destination"]: m for m in mounts if m["Type"] == "bind"}
                require(set(binds) == set(expected_mounts), "Source mount set differs")
                for destination, relative in expected_mounts.items():
                    require(binds[destination]["Source"] == str(ROOT / relative) and binds[destination]["RW"] is False,
                            "Source mount is redirected or writable: " + destination)
                require(all(m["Type"] == "bind" or (m["Type"] == "tmpfs" and m["Destination"] == "/tmp") for m in mounts), "Unexpected additional mount")
                require(set(host.get("Tmpfs") or {}) == {"/tmp"}, "Unexpected temporary mount set")
                require({"rw", "noexec", "nosuid", "nodev"} <= set(host["Tmpfs"]["/tmp"].split(",")), "Temporary mount controls differ")

                def ex(*args, timeout=30):
                    return d("exec", "-w", "/app", cid, *args, timeout=timeout)

                status = dict(line.split(":", 1) for line in ex("/bin/cat", "/proc/1/status").splitlines() if ":" in line)
                require(set(status["Uid"].split()) == {"10001"} and int(status["CapEff"], 16) == 0
                        and int(status["CapBnd"], 16) == 0 and status["NoNewPrivs"].strip() == "1"
                        and status["Seccomp"].strip() == "2", "Effective process confinement differs")
                temp_mounts = [line.split() for line in ex("/bin/cat", "/proc/1/mountinfo").splitlines() if line.split()[4] == "/tmp"]
                require(len(temp_mounts) == 1 and {"noexec", "nosuid", "nodev"} <= set(temp_mounts[0][5].split(",")), "Effective tmpfs flags differ")
                expected = {p["name"]: (p["version"], p.get("origin") or "", p["architecture"])
                            for p in read_json(ROOT / ("security/evidence/" + image + "-amd64-verified-inventory.json"))["installedApkPackages"]}
                for name in patch["images"][image]["packageNames"]:
                    item = patch["packages"][name]["pkginfo"]
                    expected[name] = (item["pkgver"], item["origin"], item["arch"])
                observed = {}
                for block in ex("/bin/cat", "/lib/apk/db/installed").strip().split("\n\n"):
                    row = dict(line.split(":", 1) for line in block.splitlines() if line[:2] in {"P:", "V:", "o:", "A:"})
                    require(row["P"] not in observed, "Duplicate installed package")
                    observed[row["P"]] = (row["V"], row.get("o", ""), row["A"])
                require(observed == expected and observed["musl"][0] == "1.2.6-r7", "Installed APK set differs from the complete projected inventory")
                hashes = dict(PATCH_HASHES, **(PYTHON_HASHES if service == "backend" else {}))
                for path, digest in hashes.items():
                    require(ex("/usr/bin/sha256sum", path).split()[0] == digest, "Installed patch bytes differ: " + path)
                require(ex("/usr/bin/readlink", "-f", "/bin/sh").strip() == "/bin/busybox", "Unexpected shell target")
                absent = ex("/bin/sh", "-c", r'''
present_paths() {
    for p do
        if [ -e "$p" ] || [ -L "$p" ]; then
            printf '%s\n' "$p"
        fi
    done
}
if [ "$(present_paths /bin/sh)" != /bin/sh ]; then
    printf '%s\n' 'Path detection positive control failed' >&2
    exit 1
fi
present_paths /usr/local/lib/node_modules /opt/pnpm /opt/yarn* \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/pnpm /usr/local/bin/pnpx \
    /usr/local/bin/corepack /usr/local/bin/yarn* /usr/local/bin/pip* \
    /usr/local/bin/uv /usr/local/bin/uvx /usr/local/lib/python3.13/ensurepip \
    /usr/local/lib/python3.13/site-packages/pip* /opt/venv/lib/python3.13/site-packages/pip* \
    /usr/local/lib/python3.13/http/__pycache__/cookiejar.*.pyc \
    /usr/local/lib/python3.13/http/cookiejar.pyc /usr/local/lib/python3.13/http/cookiejar.pyo \
    /var/run/docker.sock
''')
                require(not absent.strip(), "Unexpected inherited installer/cache/socket paths: " + absent)
                report["services"][service] = {"containerId": cid, "imageId": actual["Id"], "packageCount": len(observed),
                    "patchHashes": hashes, "confinement": "pass", "inventory": "pass", "installerAbsence": "pass",
                    "installedPackages": observed,
                    "effectiveProcess": {"uids": status["Uid"].split(), "capabilities": int(status["CapEff"], 16),
                        "boundingCapabilities": int(status["CapBnd"], 16), "noNewPrivileges": int(status["NoNewPrivs"]),
                        "seccomp": int(status["Seccomp"])},
                    "hardening": {"readOnlyRootfs": host["ReadonlyRootfs"], "memoryBytes": memory,
                        "pidsLimit": host["PidsLimit"], "nanoCpus": host["NanoCpus"], "tmpfs": host["Tmpfs"],
                        "portBindings": host["PortBindings"], "internalNetwork": network["Internal"]}}

            backend, frontend = containers["backend"], containers["frontend"]
            identity = json.loads(d("exec", backend, "/opt/venv/bin/python", "-I", "-B", "-c",
                "import sys,json,importlib.metadata as m; print(json.dumps({'python':list(sys.version_info[:3]),'packages':{d.metadata['Name'].lower():d.version for d in m.distributions()}}))"))
            wheels = read_json(ROOT / "backend/wheel-install-plan.json")
            require(identity == {"python": [3, 13, 18], "packages": {p["name"]: p["version"] for p in wheels["packages"]}}, "Python environment differs")
            require(d("exec", frontend, "node", "--version").strip() == "v24.24.0", "Node version differs")
            report["runtimeIdentities"] = dict(identity, node="v24.24.0")
            tests = d("exec", "-w", "/app", backend, "/opt/venv/bin/python", "-B", "-m", "unittest", "discover", "-s", "tests", "-p", "test_upload.py", "-v", timeout=120)
            require("Ran 11 tests" in tests and "\nOK" in tests, "Expected eleven successful backend tests")
            report["backendTests"] = tests[-6000:]
            report["typescript"] = d("exec", "-w", "/app", frontend, "node", "node_modules/typescript/bin/tsc", "--noEmit", timeout=120).strip() or "pass"

            public = None
            for address in ("1.1.1.1", "8.8.8.8"):
                try:
                    with socket.create_connection((address, 443), timeout=3):
                        public = address
                        break
                except OSError:
                    continue
            require(public is not None, "No successful host TCP control; container egress result would be inconclusive")
            python_probe = "import socket,sys; s=socket.socket(); s.settimeout(3); r=s.connect_ex((sys.argv[1],443)); s.close(); print(r); sys.exit(r==0)"
            node_probe = "const net=require('node:net');const s=net.connect({host:process.argv[1],port:443});s.setTimeout(3000);s.on('connect',()=>{s.destroy();process.exit(1)});s.on('error',e=>{console.log(e.code);s.destroy()});s.on('timeout',()=>{console.log('timeout');s.destroy()});"
            report["egress"] = {"hostControl": "connected", "target": public + ":443",
                "backend": d("exec", backend, "/opt/venv/bin/python", "-I", "-B", "-c", python_probe, public, timeout=10).strip(),
                "frontend": d("exec", frontend, "node", "-e", node_probe, public, timeout=10).strip()}
            report["checks"] = ["built-image mapping", "container and effective process confinement", "complete projected APK identities",
                                "installed patch bytes", "installer and stale-bytecode absence", "runtime and wheel identities",
                                "eleven backend tests", "TypeScript", "bounded public TCP egress"]
            report["status"] = "pass"
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
        report["errors"].append(str(exc))
    require(not REPORT.is_symlink(), "Refusing a linked output report")
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
