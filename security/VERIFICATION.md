# Verification record and deferred checks

## Completed without running project code

- Source and dependency manifests compared with the imported upstream commit.
- Locked dependency archive integrity, paths, install/startup hooks, wheel records, and advisory results inspected; see [the audit](DEPENDENCY-AUDIT.md).
- Selected image manifests, configs, layers, OS inventories, and installer bundle versions inspected; see [image evidence](evidence/reviewed-images.json).
- Python source parsed for syntax without importing it; source diff checked for whitespace errors.
- Docker Compose configuration rendered without a daemon or build; configuration inspected for mounts, published ports, privileges, limits, and network settings.
- All 15 preflight tests and five audit-tool tests passed. They exercise only our standard-library review helpers with test data. They do not import application packages.

## Run only after the prebuild gate clears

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
