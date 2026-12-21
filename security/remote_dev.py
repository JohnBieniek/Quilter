"""Run the reviewed development stack only inside its authenticated Codespace.

This is an accidental-local-execution guard, not host attestation. Connect to the
named Codespace through authenticated GitHub SSH before invoking it. Build/start/debug/adapter
require an explicitly reviewed commit; neither changes the local preflight's
execution policy. Start builds first, then starts only those local images.
The source mounts support automatic reload: stop before making unreviewed edits.
"""

import argparse
import copy
import difflib
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import socket
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
EXPECTED_ROOT = Path("/workspaces/Quilter")
EXPECTED_REPOSITORY = "JohnBieniek/Quilter"
PROJECT = "quilter-local"
SENTINEL = "__CONFIG_INSPECTION_ONLY__"
APPROVAL = "review-cleared"
POLICY_BLOCKER = "Builds remain prohibited by the current user instruction"
CONTROL_FILES = (
    "boot", "security/editor_types.py", "security/remote_dev.py", "security/vscode_debug.py", "security/preflight.py",
    "docker-compose.yml", "security/empty.env",
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def strict_json(text):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key: " + key)
            result[key] = value
        return result
    return json.loads(text, object_pairs_hook=unique)


def normalized(data):
    return data.replace(b"\r\n", b"\n")


def trusted_binary(name):
    for directory in ("/usr/bin", "/usr/local/bin"):
        candidate = Path(directory) / name
        if candidate.is_file() and not candidate.is_symlink():
            return str(candidate)
    raise RuntimeError("Trusted system executable not found: " + name)


def run(command, env, *, timeout=60, capture=True):
    result = subprocess.run(command, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                            capture_output=capture, stdout=None if capture else sys.stderr, text=True, encoding="utf-8",
                            errors="strict", timeout=timeout, check=False)
    if result.returncode:
        detail = (result.stderr or "").strip()[:2000] if capture else ""
        raise RuntimeError("Command failed: " + " ".join(command) +
                           ("\n" + detail if detail else ""))
    return result.stdout if capture else None


def git(git_binary, env, *args):
    return run([git_binary, "--no-optional-locks", "-c", "core.fsmonitor=false",
                "-c", "core.hooksPath=/dev/null", *args], env).strip()


def verify_location(args, git_binary, env):
    require(sys.platform == "linux" and os.environ.get("CODESPACES") == "true",
            "This launcher requires Linux inside GitHub Codespaces")
    require(ROOT == EXPECTED_ROOT and Path.cwd().resolve() == ROOT,
            "Run from the exact Codespace checkout: " + str(EXPECTED_ROOT))
    require(re.fullmatch(r"[a-z][a-z\d-]{2,100}", args.codespace) is not None,
            "Provide the actual Codespace name from the authenticated SSH session")
    if not os.environ.get("CODESPACE_NAME"):
        remote_metadata = strict_json(Path(
            "/workspaces/.codespaces/shared/environment-variables.json"
        ).read_text(encoding="utf-8-sig"))
        require(isinstance(remote_metadata, dict) and
                remote_metadata.get("CODESPACE_NAME") == args.codespace,
                "Codespaces metadata does not match the explicitly selected Codespace")
    require(not os.environ.get("CODESPACE_NAME") or
            os.environ["CODESPACE_NAME"] == args.codespace,
            "CODESPACE_NAME does not match this remote launch")
    repository = os.environ.get("GITHUB_REPOSITORY")
    if repository == "JohnBieniek/safety-work" and args.codespace == "quilter-g47g5944r53vgqp":
        # The original Codespace retained the pre-rename environment. Require
        # live GitHub confirmation. Only gh receives the host token.
        metadata = strict_json(run(
            [trusted_binary("gh"), "api", "user/codespaces/" + args.codespace],
            dict(env, GH_TOKEN=os.environ.get("GITHUB_TOKEN", ""))))
        repo = metadata["repository"]
        require(metadata["name"] == args.codespace and repo["id"] == 1504861805 and
                repo["private"] is True and repo["full_name"] == EXPECTED_REPOSITORY,
                "GitHub did not confirm the renamed private Codespace repository")
    else:
        require(not repository or repository == EXPECTED_REPOSITORY,
                "GITHUB_REPOSITORY does not match this remote launch")
    require(git(git_binary, env, "rev-parse", "--show-toplevel") == str(ROOT),
            "The checkout root does not match the reviewed remote location")
    origin = git(git_binary, env, "config", "--get", "remote.origin.url")
    allowed = {"https://github.com/" + EXPECTED_REPOSITORY,
               "git@github.com:" + EXPECTED_REPOSITORY}
    allowed |= {url + ".git" for url in tuple(allowed)}
    require(origin in allowed, "Git origin is not the expected private repository")
    head = git(git_binary, env, "rev-parse", "HEAD")
    require(re.fullmatch(r"[a-f\d]{40}", head) is not None,
            "The checkout does not have an ordinary full commit identity")
    if args.commit:
        require(re.fullmatch(r"[a-f\d]{40}", args.commit) is not None and
                head == args.commit, "HEAD differs from the explicitly reviewed commit")
    require(args.action not in {"build", "start", "debug", "adapter", "review-debug", "editor"} or bool(args.commit),
            "Build/start/debug/adapter require --commit with the full, source-reviewed commit")
    return head


def verify_controls(git_binary, env):
    snapshot_path = ROOT / "security/evidence/reviewed-inputs.json"
    require(not snapshot_path.is_symlink(), "The reviewed snapshot cannot be a symlink")
    snapshot = strict_json(snapshot_path.read_text(encoding="utf-8-sig"))
    require(snapshot.get("schema") == 1 and isinstance(snapshot.get("files"), dict),
            "The reviewed input snapshot has an unsupported schema")
    for relative in CONTROL_FILES:
        path = ROOT / relative
        require(path.is_file() and path.resolve() == path and not path.is_symlink(),
                "Control file is missing or redirected: " + relative)
        data = path.read_bytes()
        require(hashlib.sha256(normalized(data)).hexdigest() ==
                snapshot["files"].get(relative),
                "Control file does not match the reviewed snapshot: " + relative)
        committed = run([git_binary, "--no-optional-locks", "show", "HEAD:" + relative], env)
        require(normalized(data).decode("utf-8") == committed,
                "Control file is not the committed reviewed version: " + relative)


def require_clean(git_binary, env):
    require(not git(git_binary, env, "status", "--porcelain", "--untracked-files=all"),
            "Commit and review all source changes before remote execution")


def source_inputs(git_binary, env, head, *, prompt=False):
    """Review saved application edits against HEAD without changing the index or evidence."""
    status = run([git_binary, "--no-optional-locks", "-c", "core.fsmonitor=false",
                  "status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=all"], env)
    # verify_controls has already matched this helper to its committed hash.
    editable_source = runpy.run_path(str(ROOT / "security/preflight.py"))["editable_source"]
    changes = {}
    diff = []
    for entry in status.split("\0"):
        if not entry:
            continue
        name = entry[3:]
        require(entry[:2] in {" M", "M ", "MM", "A ", "AM", "??"} and
                editable_source(name),
                f"Requires committed review or a clean working tree: {name!r}")
        path = ROOT / name
        require(path.resolve() == path and path.is_file(), "Invalid application source path")
        data = path.read_bytes()
        changes[name] = hashlib.sha256(normalized(data)).hexdigest()
        if prompt:
            before = "" if entry[:2] in {"A ", "AM", "??"} else run(
                [git_binary, "show", head + ":" + name], env)
            diff.extend(difflib.unified_diff(before.split("\n"), normalized(data).decode().split("\n"),
                                             fromfile="HEAD/" + name, tofile=name, lineterm=""))
    if not changes:
        return changes
    digest = hashlib.sha256(json.dumps([head, changes], sort_keys=True).encode()).hexdigest()
    record = ROOT / ".git/quilter-source-review"
    if record.is_file() and not record.is_symlink() and record.read_text() == digest:
        return changes
    require(prompt, "Saved edits need review. Run boot again or review them before debugging.")
    for line in diff:
        print("".join(c if c.isprintable() else ascii(c)[1:-1] for c in line))
    require(input("Use these saved changes for boot and debugging in this Codespace? [y/N] ").lower() == "y",
            "Source review cancelled")
    with tempfile.NamedTemporaryFile(mode="w", dir=record.parent, delete=False) as review:
        review.write(digest)
    os.replace(review.name, record)
    return changes


def static_check(env, changes=None, head=None):
    command = [sys.executable, "-I", "-B", str(ROOT / "security/preflight.py")]
    if changes:
        command += ["--source-inputs", json.dumps([head, changes], sort_keys=True)]
    result = subprocess.run(command,
                            cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, encoding="utf-8",
                            errors="strict", timeout=180, check=False)
    report = strict_json(result.stdout)
    expected_keys = {"status", "staticReviewPass", "buildExecuted", "buildApprovalGranted",
                     "staticReviewBlockers", "blockers", "note"}
    require(isinstance(report, dict) and set(report) == expected_keys and
            result.returncode == 1 and report["status"] == "blocked" and
            report["staticReviewPass"] is True and report["buildExecuted"] is False and
            report["buildApprovalGranted"] is False and report["staticReviewBlockers"] == [] and
            report["blockers"] == [POLICY_BLOCKER],
            "Preflight did not return the exact static-pass/policy-only result:\n" +
            json.dumps(report, indent=2))
    return report


def compose_command(docker, config_directory):
    # An explicit local Unix socket and empty CLI config reject ambient Docker
    # contexts, remote daemons, credentials, Compose overrides and env files.
    return [docker, "--config", config_directory, "--host", "unix:///var/run/docker.sock",
            "compose", "--project-directory", str(ROOT), "--project-name", PROJECT,
            "--env-file", str(ROOT / "security/empty.env"),
            "-f", str(ROOT / "docker-compose.yml")]


def reviewed_configuration(command, env):
    inspection_env = dict(env, QUILTER_BUILD_APPROVAL=SENTINEL)
    inspection = strict_json(run(command + ["config", "--format", "json"], inspection_env))
    approved_env = dict(env, QUILTER_BUILD_APPROVAL=APPROVAL)
    approved = strict_json(run(command + ["config", "--format", "json"], approved_env))
    comparison = copy.deepcopy(approved)
    require(set(inspection.get("services", {})) == {"backend", "frontend"} and
            set(comparison.get("services", {})) == {"backend", "frontend"},
            "Unexpected Compose services")
    for name in ("backend", "frontend"):
        require(inspection["services"][name]["build"]["args"] == {"SECURITY_REVIEW": SENTINEL} and
                comparison["services"][name]["build"]["args"] == {"SECURITY_REVIEW": APPROVAL},
                "Unexpected Compose build approval arguments")
        comparison["services"][name]["build"]["args"]["SECURITY_REVIEW"] = SENTINEL
    if "x-reviewed-build" in comparison:
        require(comparison["x-reviewed-build"] == {"SECURITY_REVIEW": APPROVAL},
                "Unexpected Compose approval extension")
        comparison["x-reviewed-build"] = {"SECURITY_REVIEW": SENTINEL}
    require(comparison == inspection,
            "Remote approval changed more than the reviewed build argument")
    return approved_env


def built_image_ids(docker, config_directory, env, services):
    names = [PROJECT + "-" + service + ":latest" for service in services]
    inspected = strict_json(run(
        [docker, "--config", config_directory, "--host", "unix:///var/run/docker.sock",
         "image", "inspect", *names], env))
    require(isinstance(inspected, list) and len(inspected) == len(names),
            "Docker did not return all requested image identities")
    result = {}
    for name, details in zip(names, inspected):
        identity = details.get("Id", "")
        require(re.fullmatch(r"sha256:[a-f\d]{64}", identity) is not None and
                details.get("Os") == "linux" and details.get("Architecture") == "amd64" and
                name in details.get("RepoTags", []),
                "Unexpected built image identity or platform: " + name)
        result[name] = identity
    return result


PREVIEW_SPACE = "quilter-g47g5944r53vgqp"
PREVIEW_URL = f"https://{PREVIEW_SPACE}-5173.app.github.dev"


def check_preview_port(env, *, register=False):
    # Never forward the GitHub credential to Compose or the TCP tunnel.
    gh_env = dict(env, GH_TOKEN=os.environ.get("GITHUB_TOKEN", ""))
    ports = [trusted_binary("gh"), "codespace", "ports"]
    query = ports + ["-c", PREVIEW_SPACE, "--json", "sourcePort,visibility,browseUrl"]

    def frontend_ports():
        return [port for port in strict_json(run(query, gh_env)) if port["sourcePort"] == 5173]

    current = frontend_ports()
    if not current:
        # Codespaces discovers listening ports. On a cold start there may be
        # no port to set private yet. Never accept requests or serve data here.
        with socket.socket() as probe:
            if register:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind(("127.0.0.1", 5173))
                probe.listen(1)
            deadline = time.monotonic() + 15
            while not current and time.monotonic() < deadline:
                time.sleep(1)
                current = frontend_ports()
    require(len(current) == 1 and current[0]["visibility"] == "private" and
            current[0]["browseUrl"] == PREVIEW_URL,
            "Set Codespaces port 5173 to Private in the Ports tab before starting")


def forward_preview(docker, config_directory, env, image_id):
    # Docker does not publish loopback ports on this internal bridge. Keep
    # the host tunnel tied to this particular container, even after boot exits.
    cli = [docker, "--config", config_directory, "--host", "unix:///var/run/docker.sock"]
    container, = strict_json(run(cli + ["inspect", PROJECT + "-frontend-1"], env))
    networks = container["NetworkSettings"]["Networks"]
    require(container["State"]["Running"] and container["Image"] == image_id and
            set(networks) == {PROJECT + "_local"}, "Unexpected preview container")
    address = ipaddress.IPv4Address(networks[PROJECT + "_local"]["IPAddress"])
    require(address.is_private and not address.is_loopback, "Invalid preview address")
    # Stop the listener when Docker reports container exit. If binding fails,
    # terminate the waiter as well. Arguments are passed separately from code.
    supervisor = """
        "$1" TCP4-LISTEN:5173,bind=127.0.0.1,reuseaddr,fork,max-children=64 "$2" &
        relay=$!
        shift 2
        "$@" &
        watcher=$!
        wait -n
        kill "$relay" "$watcher" 2>/dev/null
        wait
    """
    process = subprocess.Popen(
        [trusted_binary("bash"), "-c", supervisor, "quilter-preview",
         trusted_binary("socat1"), f"TCP4:{address}:5173", *cli, "wait", container["Id"]],
        cwd=ROOT, env=env, start_new_session=True, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        time.sleep(0.25)
        require(process.poll() is None, "Preview tunnel failed. Check loopback port 5173")
        connection = http.client.HTTPConnection("127.0.0.1", 5173, timeout=2)
        try:
            connection.request("GET", "/", headers={"Host": PREVIEW_URL.removeprefix("https://")})
            response = connection.getresponse()
            if response.status == 200 and b"/src/main.tsx" in response.read(65536):
                return
        except (OSError, http.client.HTTPException):
            # The tunnel can accept connections before Vite begins listening.
            pass
        finally:
            connection.close()
    raise RuntimeError("Frontend did not serve the preview page within 30 seconds")


def start_services(command, env, services, verify_before_cleanup, after_start):
    # A frontend-only launch must not follow Compose's backend dependency.
    options = ["--no-deps"] if len(services) == 1 else []
    if "frontend" in services:
        # Retire the previous container and its tunnel before binding again.
        options.append("--force-recreate")
    try:
        run(command + ["up", "--detach", "--no-build", "--pull", "never",
                       *options, *services], env, timeout=180, capture=False)
        after_start()
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as start_error:
        # Compose may have started one service before failing on the other.
        try:
            verify_before_cleanup()
            cleanup = ["down"] if len(services) == 2 else ["stop", *services]
            run(command + cleanup, env, timeout=180, capture=False)
        except (OSError, ValueError, TypeError, KeyError, AttributeError,
                RuntimeError, subprocess.SubprocessError) as cleanup_error:
            raise RuntimeError("Remote start failed and shutdown could not be established. "
                               "Stop this Codespace through GitHub; restore the reviewed "
                               "control files before using launcher stop. Start: " + str(start_error) +
                               "; shutdown: " + str(cleanup_error)) from start_error
        print("Stopped the requested services after remote start failed", file=sys.stderr)
        raise


def debug_command(location):
    # Only pass a reviewed source path and decimal line to the pdb command parser.
    args = ["/opt/venv/bin/python", "-m", "pdb"]
    discovery = ["discover", "-s", "tests", "-v"]
    if location:
        filename, line = location
        require(re.fullmatch(r"backend/(tests/test_\w+|server/\w+)\.py", filename)
                and re.fullmatch(r"[1-9][0-9]{0,6}", line),
                "Choose a line in backend/tests/test_*.py or backend/server/*.py")
        path = ROOT / filename
        require(path.resolve() == path and path.is_file() and
                int(line) <= len(path.read_bytes().splitlines()), "Invalid breakpoint location")
        args += ["-c", f"break /app/{path.relative_to(ROOT / 'backend')}:{line}",
                 "-c", "continue"]
        if path.parent.name == "tests":
            discovery += ["-p", path.name]
    return args + ["-m", "unittest", *discovery]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "build", "start", "stop", "debug", "adapter", "review-debug", "editor"),
                        nargs="?", default="check")
    parser.add_argument("--codespace", required=True,
                        help="Codespace selected through authenticated GitHub SSH")
    parser.add_argument("--commit", help="Full commit already reviewed for remote execution")
    parser.add_argument("--service", choices=("backend", "frontend"),
                        help="Build or start just this service")
    parser.add_argument("--break-at", nargs=2, metavar=("FILE", "LINE"))
    args = parser.parse_args()
    if args.break_at and args.action != "debug":
        parser.error("--break-at requires debug")
    if args.service and args.action not in {"build", "start"}:
        parser.error("--service requires build or start")
    services = [args.service] if args.service else ["backend", "frontend"]
    if args.action in {"debug", "adapter"}:
        services = ["backend"]
    # Check the local-execution guard before invoking any external program.
    require(sys.platform == "linux" and os.environ.get("CODESPACES") == "true",
            "Remote-only launcher: no commands were executed outside Codespaces")
    with tempfile.TemporaryDirectory(prefix="quilter-remote-cli-") as empty_home:
        env = {"PATH": "/usr/bin:/usr/local/bin:/bin", "HOME": empty_home,
               "DOCKER_CONFIG": empty_home, "DOCKER_BUILDKIT": "1", "LANG": "C.UTF-8",
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
        git_binary = trusted_binary("git")
        head = verify_location(args, git_binary, env)
        verify_controls(git_binary, env)
        docker = trusted_binary("docker")
        command = compose_command(docker, empty_home)
        image_ids = {}
        changes = {}
        if args.action == "stop":
            # Shutdown remains possible when source edits or stale evidence would
            # prevent a new launch. Trusted Compose controls still cannot change.
            run(command + ["down"], dict(env, QUILTER_BUILD_APPROVAL=SENTINEL),
                timeout=180, capture=False)
        else:
            if args.action in {"start", "adapter", "debug", "review-debug"}:
                changes = source_inputs(git_binary, env, head, prompt=args.action != "adapter")
                if args.action == "review-debug":
                    print("Review complete. The debugger will run the gate before building.")
                    return 0
            else:
                require_clean(git_binary, env)

            def recheck_checkout():
                if changes:
                    require(source_inputs(git_binary, env, head) == changes,
                            "Saved files changed during preparation")
                else:
                    require_clean(git_binary, env)

            static_check(env, changes, head)
            approved_env = reviewed_configuration(command, env)
            verify_controls(git_binary, env)
            recheck_checkout()
            require(git(git_binary, env, "rev-parse", "HEAD") == head,
                    "The reviewed commit changed during inspection")
            if args.action == "debug":
                debugger = debug_command(args.break_at)
            if args.action in {"build", "start", "debug", "adapter", "editor"}:
                run(command + ["build", *services], approved_env,
                    timeout=3600, capture=False)
                verify_controls(git_binary, env)
                recheck_checkout()
                require(git(git_binary, env, "rev-parse", "HEAD") == head,
                        "The reviewed commit changed during the build")
                image_ids = built_image_ids(docker, empty_home, approved_env, services)
                if args.action == "editor":
                    static_check(env)
                    verify_controls(git_binary, env)
                    recheck_checkout()
                    editor = runpy.run_path(str(ROOT / "security/editor_types.py"))
                    editor["export"](ROOT, command, approved_env, run)
                if args.action in {"debug", "adapter"}:
                    static_check(env, changes, head)
                    recheck_checkout()
                    if args.action == "adapter":
                        verify_controls(git_binary, env)
                        adapter = runpy.run_path(str(ROOT / "security/vscode_debug.py"))
                        return adapter["run_adapter"](command, approved_env)
                    # Inherit the terminal for pdb. Compose run publishes no service ports.
                    return subprocess.run(
                        command + ["run", "--rm", "--no-deps", "--pull", "never",
                                   "backend", *debugger],
                        cwd=ROOT, env=approved_env, check=False).returncode
                if args.action == "start":
                    # Repeat the full gate with the same reviewed source hashes.
                    static_check(env, changes, head)
                    if "frontend" in services:
                        require(args.codespace == PREVIEW_SPACE, "Unexpected preview Codespace")
                        check_preview_port(env, register=True)

                    def after_start():
                        if "frontend" in services:
                            forward_preview(docker, empty_home, env,
                                            image_ids[PROJECT + "-frontend:latest"])
                            check_preview_port(env)
                            print("Open private preview at " + PREVIEW_URL)

                    # Port registration can take time. Check the binds again.
                    verify_controls(git_binary, env)
                    recheck_checkout()
                    require(git(git_binary, env, "rev-parse", "HEAD") == head,
                            "The reviewed commit changed before startup")
                    start_services(command, approved_env, services,
                                   lambda: verify_controls(git_binary, env), after_start)
        print(json.dumps({"status": "pass", "action": args.action,
                          "codespace": args.codespace, "repository": EXPECTED_REPOSITORY,
                          "commit": head, "localExecutionAuthorized": False,
                          "builtImageIds": image_ids, "runtimeValidated": False,
                          "reviewedEdits": changes}, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError, KeyError, AttributeError,
            RuntimeError, subprocess.SubprocessError) as exc:
        print("Remote launch blocked: " + str(exc), file=sys.stderr)
        sys.exit(1)
