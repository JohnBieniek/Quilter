# Verification record and deferred checks

**Static source and artifact checks do not authorize builds or application execution.** No patch transaction, dependency installation, image build or application run has occurred.

## Completed without running package code

- The December 20 refresh queried all 692 distinct selected identities, including upstream runtime tags omitted by the earlier package audit. It retained CVE-2026-124249 for Python 3.13.18 and no other selected match. Raw responses, positive controls and coverage are replayed offline by the gate.
- The Python recipe includes an exact official same-branch backport. The original file matches the pinned image and upstream runtime tag; the replacement differs only in the reviewed cookie-expiry policy check. Authored static tests inspect syntax and recipe placement without importing or executing the downloaded source. The original advisory remains visible.
- Original application manifests and locks remain identical to imported commit `8c4eb3b768138125edbec9b94339a2296cd29353`.
- The dependency audit covers 133 npm archives and 103 Python artifacts, with hash-first archive inspection, complete wheel RECORD checks, startup-hook checks and retained advisory responses.
- The exact official Alpine Node and Python metadata chains, compressed layers and uncompressed layer identities were verified. Complete APK inventories, effective filesystem paths, keys, scripts and all 132 ELF records were inspected as data.
- The glibc-removal verifier checks both selected images, two native musl addons and seven Python wheels. Historical Debian advisories are preserved rather than relabeled as patched.
- Four exact Alpine APK archives were checked against the signed repository index, package signatures and signed payload hashes. Static verification covers installed dependency/world constraints and reviewed upgrade scripts/triggers.
- All 48 projected OS package entries are covered by retained Alpine main/community advisory data. OSV covers 40 distinct binary/source identities, with known-vulnerable controls confirming that the query path reports expected findings.
- The pinned pnpm archive and its 430 detected components were inspected and queried. A separately authored graph verifier compares all artifact/hash, importer, platform and dependency edges with the original npm lock.
- The backend's offline wheel plan contains precisely the seven locked packages and selected target wheels. Their dependency closure was checked. The authored parser accepted all seven actual archives without writing or importing their contents. Synthetic tests exercise corrupt hashes, invalid records, unsafe paths, collisions, startup hooks and destination restrictions.
- Source files were parsed for Python syntax without importing the application. Pure static review-helper tests exercise missing or changed evidence, signatures, coverage omissions, changed image identities, glibc reintroduction, unsafe recipes and expanded Compose access.
- Compose configuration is rendered without contacting a daemon, reading user Docker credentials or requesting a build. Source mounts, local ports, limits, privileges, internal networking and build arguments are checked.

The [latest reassessment](REASSESSMENT.md) links current results. Exact counts, exit statuses and the snapshot hash for the earlier review remain in [static-verification.json](evidence/static-verification.json). The historical [preflight result](evidence/preflight-run.json) records that review and the user's execution prohibition.

Reproduce the static checks with an existing trusted Python installation:

```powershell
python -I -B -m unittest discover -s security/tools -p 'test_*.py'
python -I -B security/tools/verify_image_metadata.py
python -I -B security/preflight.py
```

The final command intentionally exits with status 1 and `status: blocked`, even when `staticReviewPass` is true. None of these commands installs dependencies or invokes the application. The tests use inert fixtures; the production wheel installer entry point is not run.

Raw downloaded payloads stay in ignored quarantine. Retained text evidence allows offline replay of metadata, signature, identity and coverage checks. Replaying the payload observations requires fetching the exact artifacts again. The preflight does not prove arbitrary native binary behavior.

## Deferred under the no-build instruction

- Refresh advisories and review evidence before any later execution instruction; verify the Docker Engine supports the checksum, permission, network and loopback controls.
- Execute the reviewed transaction without host credentials, SSH forwarding, home/socket mounts or broader build contexts. Verify installed versions, installer removal and the resulting filesystem inventory.
- Verify frozen pnpm installation and the backend virtual environment actually work with the recorded source recipes.
- Verify the official Python backport is installed with stale bytecode absent, and run its regression cases only in a later authorized environment.
- Check service users, read-only filesystems, source mounts, resource limits, capabilities and networking in resulting containers.
- Run application tests and frontend compilation only in a later authorized environment.
- Exercise the loopback UI with the harmless sample; check valid/invalid/oversize input, headers, local-only traffic, reload/HMR and errors.
- Test write denial, LAN denial and outbound restrictions; assess host bridge reachability separately. Verify no debugger, startup installer, persistent upload storage or uploaded content in logs.

None of these runtime items has passed. There is no universal safety or absence-of-undisclosed-defects claim.
