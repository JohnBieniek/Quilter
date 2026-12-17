# Verification record and deferred checks

**The source remediation can be checked without building. Three newer glibc findings still block safety clearance, and builds and application execution remain prohibited.** The evidence does not claim that the patch transaction has run or that a final container is safe.

## Completed without running project or package code

- The original frontend/backend manifests, npm lock and uv lock remain identical to imported commit `8c4eb3b768138125edbec9b94339a2296cd29353`.
- The application audit covers 133 npm archives and 103 Python artifacts, including complete wheel RECORD checks, installation/startup-hook checks and recorded advisory responses. See [dependency evidence](DEPENDENCY-AUDIT.md).
- The original Node, Python and uv metadata chains remain digest-pinned and verified. The Node and Python layers were fetched again and checked against both compressed digests and uncompressed diff IDs while inspecting old package scripts and trigger state.
- All nine Debian patch archives match the authenticated snapshot index identities. The static patch verifier checks declared dependencies, reverse conflicts and sequential unpack preconditions against the complete installed-package inventories. It checks the planned final state without changing the actual base inventory.
- Old and new maintainer scripts and registered triggers were inspected as text. The review records their exact bytes and applicable upgrade branches. No maintainer script was executed.
- The pinned pnpm archive passed integrity and archive inspection; its 430 detected components returned no advisory matches in the recorded npm and OSV queries.
- A restricted standard-library converter created the pnpm lock without new resolution. A separately authored verifier confirms every artifact/hash, importer specifier, platform constraint and dependency/optional/peer edge against the unchanged npm lock.
- Python sources were parsed for syntax without importing application code. Review-helper tests use inert fixtures and standard-library code; they cover drift, incomplete proof, path/hash rejection, graph changes, patch ordering, incomplete advisory coverage, unguarded stages and unreviewed Docker/Compose options.
- Docker Compose configuration was rendered without contacting a daemon or requesting a build. Exact source mounts, loopback ports, limits, privileges, internal networking and build arguments were checked.
- The preflight separates the static-remediation result from the explicit prohibition on building or running. It never grants approval.

Exact suite counts, exit statuses, syntax checks, current preflight result and snapshot hash are in [static-verification.json](evidence/static-verification.json) and [preflight-run.json](evidence/preflight-run.json). Missing or changed evidence must fail rather than being relabeled.

Reproduce the offline review checks with an existing trusted Python installation:

```powershell
python -I -B security/tools/test_audit_dependencies.py
python -I -B security/tools/test_convert_frontend_lock.py
python -I -B security/tools/test_verify_frontend_lock.py
python -I -B security/tools/test_verify_debian_patch_plan.py
python -I -B security/tools/test_verify_image_metadata.py
python -I -B security/tools/test_preflight.py
python -I -B security/tools/verify_image_metadata.py
python -I -B security/preflight.py
```

The last command intentionally exits with status 1 and `status: blocked`. Its `staticReviewPass` field describes technical review only. The separate authorization blocker remains even when there are no static-review blockers.

The retained text evidence makes the offline checks reproducible. Full archives/layers remain ignored quarantine data; replaying their acquisition requires downloading the exact pinned artifacts and checking their hashes again. The preflight rechecks retained evidence and source, not every native binary's behavior.

## Deferred: requires a later instruction

- Refresh advisories and review evidence; confirm a patched Docker Engine supports the required checksum ADD, network-disabled RUN and loopback isolation behavior.
- Execute the reviewed build with no host credentials, SSH forwarding, home/socket mounts or expanded build context. Retain logs and verify all nine package versions, empty dpkg audit, installer removal and final filesystem inventory.
- Verify frozen pnpm installation accepts the converted lock and preserves the expected layout; verify uv uses locked wheels without source builds.
- Confirm non-root services, read-only filesystems/source mounts, resource limits, dropped capabilities and intended networking in the resulting containers.
- Run the backend upload tests and frontend TypeScript/production compilation only in that later approved environment.
- Exercise the loopback UI using the harmless sample; check valid/invalid/oversize inputs, response headers, local-only traffic and error handling.
- Verify reload/HMR, failed attempts to write mounted source, LAN denial and outbound-network restrictions. Assess host bridge reachability separately.
- Confirm debugger absence, no startup installer, no persistent upload storage and no uploaded content in logs. Stop the services after verification.

None of these runtime items has passed. Static checks establish the stated source and artifact properties, not universal application safety or absence of undisclosed vulnerabilities.
