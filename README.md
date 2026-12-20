# Quilter Collaborative Scaffold

This is a separate safety-hardening checkout of the upstream scaffold. **Do not build or run the application on the user's PC.** The user has authorized development and execution inside the private GitHub Codespace instead. The reviewed recipes replace glibc-based images with musl-based Alpine images, pin authenticated OS patches, remove affected inherited installers, and preserve the original application dependency versions.

The three glibc findings are addressed by removing that component from the selected images. The backend uses a restricted offline installer for seven exact audited wheels; the frontend retains reviewed, checksum-pinned pnpm during installation only. The December 20 refresh additionally found CVE-2026-124249 in the pinned Python runtime; the official Python backport is now verified in the running remote container. See [the remote verification](security/REMOTE-DEVELOPMENT.md), [the source reassessment](security/REASSESSMENT.md) and [the evidence and its limits](security/STATUS.md).

Read [the current safety status](security/STATUS.md) and [remote development instructions](security/REMOTE-DEVELOPMENT.md) before running this project. The historical verification records describe source-only checks; they do not establish runtime safety.

## Safe checks available now

From the repository root, use an existing trusted Python installation:

```powershell
python -I -B security/preflight.py
```

This only checks evidence, file hashes, dependency graph equivalence, and rendered Docker Compose configuration. It never installs, imports the application, builds, starts containers, or grants build approval. It reports static review separately from execution authorization. Its blocked result and non-success exit preserve the original default prohibition; the separate remote launcher requires all technical checks to pass before applying the later remote-only authorization.

**Passing static checks does not authorize local execution.** Use the remote workflow for development. The [verification record](security/VERIFICATION.md) separates historical static evidence from installation and runtime behavior.

The dependency audit tool in `security/tools/` downloads package archives into ignored quarantine, verifies their hashes before inspecting archive metadata, and queries advisory services. It does not install or run those packages. See [dependency evidence and limitations](security/DEPENDENCY-AUDIT.md).

## Remote development workflow

The app accepts one UTF-8 JSON file up to 10 MiB and displays its text. Start with [the harmless sample](examples/sample.json); do not use private documents, API keys, or production data.

The reviewed configuration restricts the browser UI to `http://127.0.0.1:5173` and the backend to loopback port 8080. Source mounts are read-only from inside the containers, while host edits remain visible to Vite HMR and Flask reload. Changes to dependencies, build recipes, access settings, or executable source require review before execution.

The configuration refuses to proceed without a review value. Dockerfiles also stop before dependency installation without the expected value. These prevent accidental starts; they are not an unbypassable security boundary. Do not set an approval value or run Docker directly to work around a failed preflight.

Preflight proves restrictions only for its explicit Compose file, empty environment file and sanitized environment. The remote launcher binds its launch to those inputs; an ordinary Compose invocation could load unreviewed overrides or ambient settings. Stop the services before editing: Flask reload and Vite HMR otherwise execute changed source immediately.

This remains a private development scaffold. Public deployment is not enabled or approved. The private repository is [JohnBieniek/safety-work](https://github.com/JohnBieniek/safety-work), on `safety-hardening`. The original source remote is named `upstream`, with pushes disabled. Builds and app processes belong in the Codespace; the PC only uses the browser and optional private port tunnel.
