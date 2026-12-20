# Quilter Collaborative Scaffold

This is a separate safety-hardening checkout of the upstream scaffold. **Builds and application execution remain prohibited.** The reviewed recipes replace glibc-based images with musl-based Alpine images, pin authenticated OS patches, remove affected inherited installers, and preserve the original application dependency versions.

The three glibc findings are addressed by removing that component from the selected images. The backend uses a restricted offline installer for seven exact audited wheels; the frontend retains reviewed, checksum-pinned pnpm. The December 20 refresh additionally found CVE-2026-124249 in the pinned Python runtime; the recipe now includes the exact official Python backport, without claiming it has been applied. See [the fresh reassessment](security/REASSESSMENT.md) and [the evidence and its limits](security/STATUS.md).

Read [the current safety status](security/STATUS.md) before doing anything with this project. No dependencies have been installed, no application code has been run, and no images have been built for this checkout.

## Safe checks available now

From the repository root, use an existing trusted Python installation:

```powershell
python -I -B security/preflight.py
```

This only checks local evidence, file hashes, dependency graph equivalence, and rendered Docker Compose configuration. It never installs, imports the application, builds, starts containers, or grants build approval. It reports static review separately from execution authorization. A blocked result and non-success exit remain expected because the user prohibited building or running.

The current task authorizes source remediation, static verification and a local commit only. **Do not build or run the application, even if static checks pass.** The [verification record](security/VERIFICATION.md) separates static evidence from untested installation and runtime behavior.

The dependency audit tool in `security/tools/` downloads package archives into ignored quarantine, verifies their hashes before inspecting archive metadata, and queries advisory services. It does not install or run those packages. See [dependency evidence and limitations](security/DEPENDENCY-AUDIT.md).

## Intended local workflow after the gate clears

The app accepts one UTF-8 JSON file up to 10 MiB and displays its text. Start with [the harmless sample](examples/sample.json); do not use private documents, API keys, or production data.

The reviewed configuration restricts the browser UI to `http://127.0.0.1:5173` and the backend to loopback port 8080. Source mounts are read-only from inside the containers, while host edits remain visible to Vite HMR and Flask reload. Changes to dependencies, build recipes, access settings, or executable source require review before execution.

The configuration refuses to proceed without a review value. Dockerfiles also stop before dependency installation without the expected value. These prevent accidental starts; they are not an unbypassable security boundary. Do not set an approval value or run Docker directly to work around a failed preflight.

Preflight proves restrictions only for its explicit Compose file, empty environment file and sanitized environment. A future launch must use that same reviewed configuration and be checked again; an ordinary Compose invocation could load unreviewed overrides or ambient settings. No launch command is authorized here.

This remains a local development scaffold. Public deployment is not enabled or approved. The source remote is named `upstream`, with pushes disabled; this repository has not been published elsewhere.
