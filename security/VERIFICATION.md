# Verification record and deferred checks

**Conclusion: the scaffold is still blocked from building or running.** Passing static checks establish the recorded controls and evidence integrity, not overall application safety. The current instruction permits verification and a local commit only; it does not authorize a build even after a future passing preflight.

## Completed without running project code

- Source and dependency manifests compared with the imported upstream commit.
- All 133 locked npm archives and 103 Python artifacts rechecked with the strengthened archive inspector; registry/advisory queries refreshed; no queried application dependency advisory matches. See [the audit](DEPENDENCY-AUDIT.md).
- Re-fetched the six pinned image manifests/configs as exact registry response bytes and verified their digests and sizes before saving. The offline verifier checks index, manifest, config, platform/version, absence of inherited ONBUILD commands, and recorded layer-inventory consistency. See [metadata verification](evidence/image-metadata-verification.json).
- Earlier layer, OS inventory, and npm bundle findings remain recorded in [image evidence](evidence/reviewed-images.json). Layers, signed package indexes/keyring, and npm installer archives were not downloaded or independently re-inspected in this follow-up. Their earlier inspection cannot be fully replayed from the retained files alone.
- Python source parsed for syntax without importing it; source diff checked for whitespace errors.
- Docker Compose configuration rendered without a daemon or build; configuration inspected for mounts, published ports, privileges, limits, and network settings.
- All 40 helper tests passed: 21 preflight, 12 archive-boundary, and seven metadata-integrity tests. These include deliberately incomplete reports, unreviewed Compose options, unguarded Docker stages, changed verifier source, reformatted metadata, incomplete wheel records, and startup hooks. They exercise only standard-library review helpers and inert test data; no application packages are imported.
- The actual preflight refuses approval for the existing OS/npm findings. The [static verification output](evidence/static-verification.json) and [preflight result](evidence/preflight-run.json) record the exact outcome and reviewed snapshot hash.

Reproduce the offline checks from the repository root with an existing trusted Python installation:

```powershell
python -I -B security/tools/test_audit_dependencies.py
python -I -B security/tools/test_verify_image_metadata.py
python -I -B security/tools/test_preflight.py
python -I -B security/tools/verify_image_metadata.py
python -I -B security/preflight.py
```

The last command is expected to exit with status 1 and `status: blocked`. It does not build or start anything. These checks have no build or approval option. Missing, modified, stale, or inconsistent evidence must not be relabeled as passing.

## Deferred: requires a later instruction and cleared prerequisites

- Confirm the actual Docker Engine version supports loopback isolation and the reviewed Linux/amd64 configuration; use a currently patched release.
- Build with no host credentials, SSH forwarding, home/socket mounts, or unreviewed build context. Keep logs and image inventory. Confirm installed OS and installer versions match the approved remediation.
- Verify final services run as the non-root user with a read-only root filesystem and source mounts, bounded tmpfs/CPU/memory/processes, dropped capabilities, no-new-privileges, and the intended internal network.
- Run `/opt/venv/bin/python -m unittest discover -s tests` from `/app` in the backend's approved environment. The test file is included in the backend image. It covers valid/BOM/large/invalid JSON, exact size limits, multipart restrictions, cross-origin and Host checks, and response headers.
- Run the frontend TypeScript check and production compilation only inside the approved build environment. No frontend compiler has been run during this safety work.
- Open the loopback UI, upload `examples/sample.json`, confirm exact text, malformed/oversize feedback, and inspect browser traffic for only local API/module/HMR requests.
- Confirm HMR and Flask reload see host edits, while container attempts to write source fail. Restart after changes to native-loaded config helper modules if needed.
- Verify LAN access fails and normal outbound Internet access is blocked; assess host bridge-gateway reachability separately. Confirm intended uploads still work with the resource and tmpfs limits.
- Confirm no debugger is exposed, no installer runs on startup, and no uploaded content appears in logs or persistent container storage. Stop the services after the sample exercise.

No item in this deferred list has been reported as passed.
