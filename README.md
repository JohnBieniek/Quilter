# Quilter

## Start the frontend and backend

**Run these commands only in the [private Quilter Codespace](https://quilter-g47g5944r53vgqp.github.dev/?folder=/workspaces/Quilter) terminal.** Read the [safety status](security/STATUS.md) and [remote development guide](security/REMOTE-DEVELOPMENT.md) first. For editor access or sign-in recovery, see [Codex in the renamed workspace](security/REMOTE-DEVELOPMENT.md#codex-in-the-renamed-workspace).

From `/workspaces/Quilter` on the reviewed base commit, choose one command.

| Command | Starts |
| --- | --- |
| `boot` | Frontend and backend |
| `docker compose up --build` | Same as `boot` with the Codespace shortcut installed |
| `boot front-end` | Vite only |
| `boot back-end` | Flask only |

Run `boot stop` before editing because Flask and Vite reload saved code immediately. Save your changes, run `boot`, review the displayed diff and type `y` followed by Enter. No staging or commit is needed for supported source edits. The same review covers F5 and both single-service commands.

Supported edits include additions and changes to `backend/main.py`, `backend/server/*.py`, `backend/tests/test_*.py`, `frontend/index.html` and TypeScript, JavaScript, CSS and JSON source files under `frontend/src`. Deletions, dependency files, build recipes, runtime configuration and other changes still require a committed review.

The launcher checks the reviewed commit and builds the selected containers before starting them in the background. Starting one leaves the other alone. Uploads need both services.

The Codespace has a user-local Docker shortcut. It routes only the exact command above from this checkout to `./boot` and passes other arguments to system Docker. After a rebuild, if `~/.local/bin/docker` is absent, restore the reviewed copy with `install -m 755 security/codespace-docker ~/.local/bin/docker` and run `hash -r` in Bash.

If the Codespace was rebuilt and the shortcut is missing, use `./boot` or restore it with `ln -s /workspaces/Quilter/boot ~/.local/bin/boot`. After reviewing a new commit, save its full 40-character hash in this checkout with `git config --local quilter.reviewedCommit FULL_REVIEWED_COMMIT`. See the [manual launch instructions](security/REMOTE-DEVELOPMENT.md#launch-and-stop) for the underlying checks.

After `boot`, open [Quilter in your browser](https://quilter-g47g5944r53vgqp-5173.app.github.dev) while signed into GitHub. You can also use **Ports → 5173 → Preview in Editor** where available. Keep port 5173 private. See [preview instructions](security/REMOTE-DEVELOPMENT.md#private-application-preview). Vite forwards API requests to Flask. Keep backend port `8080` private and unforwarded.

Stop both services from the Codespace repository root before editing application code, dependencies, configuration or build recipes.

```sh
python3 -I -B security/remote_dev.py stop --codespace quilter-g47g5944r53vgqp
```

## Editor type information

In the private Codespace, run `./boot editor` from a clean, reviewed checkout after a rebuild or dependency change. It builds the reviewed containers, checks TypeScript inside the frontend and creates an ignored root `node_modules` cache containing TypeScript declarations, resolution metadata and generated Python stubs. VS Code reads these files for completion and diagnostics. The application uses its own dependencies in the containers. Reload the editor window if it still shows missing imports.

## Debug backend tests

In the private Codespace, click beside an executable line in either test file to set a red breakpoint. Select **Run and Debug → Quilter: Debug backend tests** and press **F5**. Both test files run. Use **Variables** to inspect locals, **F10** to step over and **Debug Console** for output. Stop debugging before editing. Save your changes before pressing **F5**. When the terminal shows a diff, review it and type `y` followed by Enter to debug those files without committing.

The launcher remembers the last reviewed set of saved files for that commit in `.git/quilter-source-review`. It checks those hashes in memory during preflight. A changed diff needs a fresh review.

The launcher copies only hash-checked Python sources from the Codespace Python Debugger extension (debugpy 1.8.20) to temporary container storage. The adapter communicates over standard input and output without publishing ports. If the extension changes those files, review the new version before updating the digest.

### Optional terminal debugger

For terminal debugging, put the cursor on an executable line inside a test, then choose **Terminal → Run Task → Quilter: Debug backend tests at cursor**. Try the assertion in `test_ranking` and type `p result` at the `(Pdb)` prompt. The task runs the selected test file. Choosing a line in `backend/server/*.py` runs both test files.

The task uses Python’s terminal debugger. VS Code gutter breakpoints do not apply. Use `n` to step over, `s` to step into, `l` to list source, `c` to continue and `q` to quit. After the summary, pdb returns to the start. Quit before editing code.

From the same checkout, run `./boot debug backend/tests/test_upload.py 31` for a cursor-free example or `./boot debug` to pause before discovery. The same review of saved edits applies. Each session builds the backend and runs a disposable container without publishing ports or starting either server.

## Safety overview

This is a separate safety-hardening checkout of the upstream scaffold. **Do not build or run the application on the user's PC.** The user has authorized development and execution inside the private GitHub Codespace instead. The reviewed recipes replace glibc-based images with musl-based Alpine images, pin authenticated OS patches, remove affected inherited installers, and preserve the original application dependency versions.

The three glibc findings are addressed by removing that component from the selected images. The backend uses a restricted offline installer for seven exact audited wheels; the frontend retains reviewed, checksum-pinned pnpm during installation only. The December 20 refresh additionally found CVE-2026-124249 in the pinned Python runtime; the official Python backport was verified in the earlier remote runtime check. See [the remote verification](security/REMOTE-DEVELOPMENT.md), [the source reassessment](security/REASSESSMENT.md) and [the evidence and its limits](security/STATUS.md).

## Safe checks available now

From the repository root, use an existing trusted Python installation:

```powershell
python -I -B security/preflight.py
```

This only checks evidence, file hashes, dependency graph equivalence, and rendered Docker Compose configuration. It never installs, imports the application, builds, starts containers, or grants build approval. It reports static review separately from execution authorization. Its blocked result and non-success exit preserve the original default prohibition; the separate remote launcher requires all technical checks to pass before applying the later remote-only authorization.

**Passing static checks does not authorize local execution.** Use the remote workflow for development. The [verification record](security/VERIFICATION.md) separates historical static evidence from installation and runtime behavior.

The dependency audit tool in `security/tools/` downloads package archives into ignored quarantine, verifies their hashes before inspecting archive metadata, and queries advisory services. It does not install or run those packages. See [dependency evidence and limitations](security/DEPENDENCY-AUDIT.md).

## Remote development workflow

Paste JSON and select **Validate JSON**, or choose **Upload file**. Both accept up to 10 MiB of UTF-8 JSON and display the original text. Start with [the harmless sample](examples/sample.json); do not use private documents, API keys, or production data.

With both services running, open the [private API guide](https://quilter-g47g5944r53vgqp-5173.app.github.dev/api) or try this in the Codespace terminal.

```sh
curl -H 'X-Quilter-Upload: 1' -H 'Content-Type: application/json' --data-binary @examples/sample.json http://127.0.0.1:5173/api/upload
```

The private preview and loopback UI proxy requests to Flask. Keep port 8080 unforwarded. Source mounts are read-only from inside the containers, while host edits remain visible to Vite HMR and Flask reload. Changes to dependencies, build recipes, access settings, or executable source require review before execution.

The configuration refuses to proceed without a review value. Dockerfiles also stop before dependency installation without the expected value. These prevent accidental starts; they are not an unbypassable security boundary. Do not set an approval value or run Docker directly to work around a failed preflight.

Preflight proves restrictions only for its explicit Compose file, empty environment file and sanitized environment. The remote launcher binds its launch to those inputs; an ordinary Compose invocation could load unreviewed overrides or ambient settings. Stop the services before editing: Flask reload and Vite HMR otherwise execute changed source immediately.

This remains a private development scaffold. Public deployment is not enabled or approved. The private repository is [JohnBieniek/Quilter](https://github.com/JohnBieniek/Quilter), on `safety-hardening`. The original source remote is named `upstream`, with pushes disabled. Builds and app processes belong in the Codespace; the PC only uses the browser and optional private port tunnel.
