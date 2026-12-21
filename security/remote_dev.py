"""Run the reviewed development stack only inside its authenticated Codespace.

This is an accidental-local-execution guard, not host attestation. Connect to the
named Codespace through authenticated GitHub SSH before invoking it. Build/start
require an explicitly reviewed commit; neither changes the local preflight's
execution policy. Start builds first, then starts only those local images.
The source mounts support automatic reload: stop before making unreviewed edits.
"""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
EXPECTED_ROOT = Path("/workspaces/Quilter")
EXPECTED_REPOSITORY = "JohnBieniek/Quilter"
PROJECT = "quilter-local"
SENTINEL = "__CONFIG_INSPECTION_ONLY__"
APPROVAL = "review-cleared"
POLICY_BLOCKER = "Builds remain prohibited by the current user instruction"
CONTROL_FILES = (
    "boot", "security/remote_dev.py", "security/preflight.py",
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
                            capture_output=capture, text=True, encoding="utf-8",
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
    require(args.action not in {"build", "start"} or bool(args.commit),
            "Build/start require --commit with the full, source-reviewed commit")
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


def static_check(env):
    result = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "security/preflight.py")],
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


def start_services(command, env, services, verify_before_cleanup):
    # A frontend-only launch must not follow Compose's backend dependency.
    options = ["--no-deps"] if len(services) == 1 else []
    try:
        run(command + ["up", "--detach", "--no-build", "--pull", "never",
                       *options, *services], env, timeout=180, capture=False)
    except (OSError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as start_error:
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "build", "start", "stop"),
                        nargs="?", default="check")
    parser.add_argument("--codespace", required=True,
                        help="Codespace selected through authenticated GitHub SSH")
    parser.add_argument("--commit", help="Full commit already reviewed for remote execution")
    parser.add_argument("--service", choices=("backend", "frontend"),
                        help="Build or start just this service")
    args = parser.parse_args()
    if args.service and args.action not in {"build", "start"}:
        parser.error("--service requires build or start")
    services = [args.service] if args.service else ["backend", "frontend"]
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
        if args.action == "stop":
            # Shutdown remains possible when source edits or stale evidence would
            # prevent a new launch. Trusted Compose controls still cannot change.
            run(command + ["down"], dict(env, QUILTER_BUILD_APPROVAL=SENTINEL),
                timeout=180, capture=False)
        else:
            require_clean(git_binary, env)
            static_check(env)
            approved_env = reviewed_configuration(command, env)
            verify_controls(git_binary, env)
            require_clean(git_binary, env)
            require(git(git_binary, env, "rev-parse", "HEAD") == head,
                    "The reviewed commit changed during inspection")
            if args.action in {"build", "start"}:
                run(command + ["build", *services], approved_env,
                    timeout=3600, capture=False)
                verify_controls(git_binary, env)
                require_clean(git_binary, env)
                require(git(git_binary, env, "rev-parse", "HEAD") == head,
                        "The reviewed commit changed during the build")
                image_ids = built_image_ids(docker, empty_home, approved_env, services)
                if args.action == "start":
                    # Recheck after the build: mounted source must still be the
                    # reviewed commit, and advisory evidence must still be fresh.
                    static_check(env)
                    start_services(command, approved_env, services,
                                   lambda: verify_controls(git_binary, env))
        print(json.dumps({"status": "pass", "action": args.action,
                          "codespace": args.codespace, "repository": EXPECTED_REPOSITORY,
                          "commit": head, "localExecutionAuthorized": False,
                          "builtImageIds": image_ids, "runtimeValidated": False}, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError, KeyError, AttributeError,
            RuntimeError, subprocess.SubprocessError) as exc:
        print("Remote launch blocked: " + str(exc), file=sys.stderr)
        sys.exit(1)
