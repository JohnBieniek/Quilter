# Private remote development

The user requested a place to code, run Quilter and use Codex safely outside their PC, and completed GitHub Codespaces authorization. This authorizes development and execution in the private Codespace below. It does not authorize application builds or execution on their PC, public deployment, public ports, or uploading private documents.

- Browser editor: https://quilter-g47g5944r53vgqp.github.dev/?folder=/workspaces/Quilter
- Private repository: https://github.com/JohnBieniek/Quilter
- Branch: `safety-hardening`
- Remote checkout: `/workspaces/Quilter`
- Machine: two cores, 8 GB memory; idle timeout: 30 minutes; stopped-workspace retention: seven days.

## Codex in the renamed workspace

The existing Codespace is associated with the private `JohnBieniek/Quilter` repository. Use the browser editor link above to open `/workspaces/Quilter` explicitly. The Codespace hostname is its permanent identity; restarting does not change the selected editor folder. The original Codespace startup path `/workspaces/safety-work` must remain a real directory, not a symlink. It is an empty startup placeholder; the only checkout is `/workspaces/Quilter`. Do not replace the startup directory with a compatibility symlink: GitHub rejects it during startup and enters recovery mode. The reviewed launcher requires the canonical Quilter directory and repository origin.

During the December 20 recovery, the official OpenAI extension was present but the terminal `codex` command and cached login were missing. The command was restored using the extension's installed Linux binary. The user completed a fresh ChatGPT device login, `codex login status` confirmed it, and a read-only Codex request in `/workspaces/Quilter` returned `Quilter Codex connection verified.` without invoking tools. No local authentication cache was copied.

Open the Codex sidebar using the editor command **Codex: Open Codex Sidebar**, or use the Codespace terminal:

```sh
cd /workspaces/Quilter
codex login status
codex
```

If signed out, run `codex login --device-auth` in that remote terminal and complete the displayed OpenAI sign-in in your browser. The CLI and extension share cached credentials. See the [official authentication instructions](https://learn.chatgpt.com/docs/auth#login-on-headless-devices). If the sidebar still shows the previous login state, use **Developer: Reload Window**, then reopen Codex.

Keep the existing Codespace for normal work. A container rebuild can remove tooling and login state outside `/workspaces`; a stop/start preserves those files. See [GitHub's rebuild and persistence documentation](https://docs.github.com/en/codespaces/developing-in-a-codespace/rebuilding-the-container-in-a-codespace). No application containers were running during this editor recovery; it did not rebuild or retest the application. Use the reviewed launch workflow below when application execution is needed.

## December 21 startup repair

A cold start rejected the old `safety-work` symlink and entered the Alpine recovery environment. GitHub preserved that symlink as `/workspaces/safety-work_recovery` and created a real, empty `/workspaces/safety-work` directory. A normal Codespaces rebuild restored the default Ubuntu editor environment while preserving the canonical Quilter checkout. No custom devcontainer configuration or application startup hooks were added.

The official Codex extension and its terminal command were restored remotely. A subsequent complete stop/start returned to the normal `codespace` user without the recovery-mode flag, retained the Codex installation, preserved the clean checkout, and passed `security/remote_dev.py check`. The rebuilt editor lost its previous Codex login, so fresh account sign-in is required. This recovery did not build or start Quilter, and its application runtime remains unvalidated for this rebuilt environment. Application containers were absent before the restart check.

## Launch and stop

Only run these commands in the Codespace terminal. Use the full commit hash that has actually been reviewed, rather than assuming a newly edited commit is approved.

```sh
cd /workspaces/Quilter
python3 -I -B security/remote_dev.py check --codespace quilter-g47g5944r53vgqp
python3 -I -B security/remote_dev.py start --codespace quilter-g47g5944r53vgqp --commit FULL_REVIEWED_COMMIT
python3 -I -B security/remote_dev.py stop --codespace quilter-g47g5944r53vgqp
```

`check` does not build or run the application. `start` requires the reviewed base commit and passing static review, builds the reviewed containers remotely, rechecks source, then starts without another build or image pull. The launcher uses explicit Compose files, an empty environment file and temporary empty Docker configuration, with the remote Unix Docker socket. It refuses a Windows/local invocation. Its environment checks prevent accidental misuse; the authenticated GitHub SSH connection establishes which remote machine is being used.

**Stop before editing executable source, dependencies, configuration or build recipes.** Flask reload and Vite HMR otherwise execute source edits immediately. Run `boot stop` before editing. For [supported source changes](../README.md#start-the-frontend-and-backend), `boot` shows the diff and asks for review before using its hashes in memory during preflight. It keeps the base commit and evidence unchanged. For other changes, review the changes, update the corresponding reviewed-input hashes, commit and recheck before restarting. Do not bypass a failed technical gate.

## Private application preview

Run `boot` for both services or `boot front-end` for the UI alone. Open [Quilter](https://quilter-g47g5944r53vgqp-5173.app.github.dev) while signed into GitHub. In **Ports**, right-click **5173** and choose **Preview in Editor** if available. If embedded sign-in fails, use **Open in Browser**. Keep 5173 private and leave 8080 unforwarded.

The launcher checks the private forwarding URL with GitHub CLI. It uses the Codespace’s existing socat utility to forward only 127.0.0.1:5173 to the reviewed frontend on the internal network. Docker wait ties the tunnel to the frontend container. Starting the frontend recreates the selected containers. Vite accepts the exact preview hostname and maps matching HTTPS upload origins to the loopback origin for Flask. Use harmless sample data only.

For an optional SSH tunnel, read the current frontend address in the Codespace after startup.

```sh
docker inspect quilter-local-frontend-1 --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'
```

Use that address in a loopback-only SSH tunnel from the PC. The address recorded in the earlier runtime check was `172.18.0.3`; inspect the new frontend after startup and substitute its current address in this example:

```powershell
gh codespace ssh --codespace quilter-g47g5944r53vgqp -- -N -o ExitOnForwardFailure=yes -L 127.0.0.1:5173:172.18.0.3:5173
```

Then open http://127.0.0.1:5173 in the browser. This runs only the tunnel and browser on the PC; all builds, dependencies and application processes remain remote. Keep the tunnel command running while using the preview, and refresh the target address after recreating containers. Use the harmless `examples/sample.json` upload for verification. Do not change the internal network or publish a public port to work around forwarding.

The containers retain non-root execution, read-only roots and source mounts, dropped capabilities, no-new-privileges, process/memory/CPU limits, bounded temporary filesystems and an internal network. These are isolation controls, not a proof against all vulnerabilities or container escape. The Codespace is also a development machine with GitHub/Codex credentials outside the application containers: do not mount its home directory, credentials or Docker socket into Quilter.

## Verification status

The initial remote source checkout at `583e83ba71014e3afba121d2bd196cef88ebbfd1` passed the static preflight with no technical blockers. The default preflight still reports the historical policy prohibition; the new launcher separates that result from remote-only authorization.

The remote build and runtime checks passed at `6f2822b4199ca1052fb1d17b294c5bc961efcf1c`. The first build exposed an inaccessible wheel staging directory; the fix creates that directory with mode `755` before downloading read-only wheels. The installer still runs without root privileges. See [the captured runtime report](evidence/remote-runtime-verification.json) and [its verifier](tools/verify_remote_runtime.py).

Verified remotely:

- Built image identities match the running backend and frontend.
- Complete installed Alpine package sets, patched BusyBox/SSL client/SQLite bytes, Python backport bytes, and the seven exact Python packages match the review.
- Both services run as user `10001`, with no effective or bounding capabilities, no-new-privileges, seccomp filtering, read-only roots/source binds, bounded resources and restricted temporary mounts.
- All eleven backend tests pass, including upload limits, malformed JSON, hostile hosts/origins and response headers. TypeScript passes.
- A public TCP control succeeds from the Codespace, while the same connection fails from each application container.
- The live frontend returns HTTP success; valid upload works through its API proxy, while malformed JSON, missing upload header and cross-origin upload are rejected. The loopback SSH preview also returns HTTP success on the PC.
- The frontend Codespaces port is private; the PC tunnel listens only on `127.0.0.1`. No backend port is shared through Codespaces.
- The remote safety helper suite passed all 162 tests, and launcher checks rejected a missing Codespaces environment, a wrong workspace identity and a wrong commit.

The runtime report retains the test output, including a multipart-rejection resource warning: a partial upload stream is closed by Python finalization rather than an explicit parser cleanup. Repeated large malformed-upload cleanup remains untested. This is bounded verification, not proof of complete safety: browser visual behavior, reload/HMR, host-bridge isolation, all network protocols, cookie-policy behavior regressions and container escape resistance were not established. No application build or server execution has taken place on the user's PC. Historical static evidence remains unchanged.
