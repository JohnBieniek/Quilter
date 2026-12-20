# Private remote development

The user requested a place to code, run Quilter and use Codex safely outside their PC, and completed GitHub Codespaces authorization. This authorizes development and execution in the private Codespace below. It does not authorize application builds or execution on their PC, public deployment, public ports, or uploading private documents.

- Browser editor: https://quilter-g47g5944r53vgqp.github.dev
- Private repository: https://github.com/JohnBieniek/safety-work
- Branch: `safety-hardening`
- Remote checkout: `/workspaces/safety-work`
- Machine: two cores, 8 GB memory; idle timeout: 30 minutes; stopped-workspace retention: seven days.

Codex CLI and the official OpenAI editor extension are installed in the remote environment. Sign in there with ChatGPT; do not copy a local authentication cache or add credentials to Git. In a Codespace terminal, run `codex` from the repository to begin coding.

## Launch and stop

Only run these commands in the Codespace terminal. Use the full commit hash that has actually been reviewed, rather than assuming a newly edited commit is approved.

```sh
cd /workspaces/safety-work
python3 -I -B security/remote_dev.py check --codespace quilter-g47g5944r53vgqp
python3 -I -B security/remote_dev.py start --codespace quilter-g47g5944r53vgqp --commit FULL_REVIEWED_COMMIT
python3 -I -B security/remote_dev.py stop --codespace quilter-g47g5944r53vgqp
```

`check` does not build or run the application. `start` requires a clean committed checkout and passing static review, builds the reviewed containers remotely, rechecks source, then starts without another build or image pull. The launcher uses explicit Compose files, an empty environment file and temporary empty Docker configuration, with the remote Unix Docker socket. It refuses a Windows/local invocation. Its environment checks prevent accidental misuse; the authenticated GitHub SSH connection establishes which remote machine is being used.

**Stop before editing executable source, dependencies, configuration or build recipes.** Flask reload and Vite HMR otherwise execute source edits immediately. Review the changes, update the reviewed-input snapshot only for reviewed files, commit, and recheck before restarting. Do not bypass a failed technical gate.

## Private application preview

Keep frontend port `5173` private. Do not publish backend port `8080`. The current application accepts loopback hosts and same-origin requests; a generic Codespaces HTTPS preview URL is not supported by these restrictions.

Use a private local tunnel from the PC:

```powershell
gh codespace ports forward 5173:5173 --codespace quilter-g47g5944r53vgqp
```

Then open http://127.0.0.1:5173 in the browser. This runs only the tunnel and browser on the PC; all builds, dependencies and application processes remain remote. Keep the tunnel command running while using the preview. Use the harmless `examples/sample.json` upload for verification.

The containers retain non-root execution, read-only roots and source mounts, dropped capabilities, no-new-privileges, process/memory/CPU limits, bounded temporary filesystems and an internal network. These are isolation controls, not a proof against all vulnerabilities or container escape. The Codespace is also a development machine with GitHub/Codex credentials outside the application containers: do not mount its home directory, credentials or Docker socket into Quilter.

## Verification status

The initial remote source checkout at `583e83ba71014e3afba121d2bd196cef88ebbfd1` passed the static preflight with no technical blockers. The default preflight still reports the historical policy prohibition; the new launcher separates that result from remote-only authorization.

Runtime verification is pending. No application build or execution has taken place on the user's PC. Historical static evidence remains unchanged and does not stand in for runtime checks.
