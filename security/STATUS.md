# Safety status: remediation prepared, execution prohibited

Reviewed December 17, 2026. Upstream: https://github.com/daleshort/QuilterScaffold

The original OS and installer findings have source-level remediations. **Three newer glibc findings still block the safety review. No image has been built, no dependency has been installed, and no application code has run.** Build and runtime safety are not claimed. This task explicitly prohibits builds, including after static checks pass.

## Remaining blockers

Debian currently marks both planned glibc versions vulnerable to [CVE-2026-146838](https://security-tracker.debian.org/tracker/CVE-2026-146838), [CVE-2026-146837](https://security-tracker.debian.org/tracker/CVE-2026-146837) and [CVE-2026-145112](https://security-tracker.debian.org/tracker/CVE-2026-145112). The first concerns charset conversion, the second message-catalog loading through an attacker-controlled LANG value, and the third POSIX regular-expression handling during allocation failure. The supported-suite patches reviewed here do not fix these findings; the catalog issue is also listed as unfixed in unstable.

Build and service settings now fix LANG and LC_ALL to C.UTF-8, restricting the charset/catalog trigger configuration. That is a mitigation, not proof that every affected call path is unreachable. All three findings remain recorded blockers. No risk acceptance or blanket safety clearance has been inferred.

## Changes and evidence

| Finding | Remediation prepared | Evidence |
| --- | --- | --- |
| Debian bases lag glibc, zstd and OpenSSL fixes | Add an exact, checksum-pinned OS patch stage inherited by dependency and runtime stages | Signed Debian release/index evidence, all nine patch archive identities, dependency closure, unpack ordering and old/new maintenance-script reviews |
| npm contains affected tar, glob and minimatch | Remove inherited npm, pnpm, yarn, corepack and node-gyp directories and command links from both frontend stages; use the separately reviewed pnpm archive only in the dependency stage | Exact archive checksum; 430 detected components queried against npm and OSV; no matches returned |
| Installer change could alter dependencies | Preserve the original npm lock and derive a pnpm lock without resolution or package-manager execution | Independent comparison preserves 133 artifact identities and hashes, 134 npm locations, 14 direct dependencies, 213 resolved edges and 15 absent optional edges |
| Patch or installer changes could be bypassed | Require the complete reviewed Docker recipe, patch-stage inheritance and per-stage guards | Dockerfile and Compose static checks |

The selected bases remain the inspected immutable Node 24 Bookworm and Python 3.13 Trixie images. Their recorded installed versions are unchanged; the patch recipe has not run. It downloads only the reviewed Debian snapshot archives with individual SHA-256 checks, unpacks the complete patch set, configures pending packages with networking disabled, requires an empty dpkg audit, and checks every target version. Both dependency installation and runtime stages inherit this patched stage. The [image record](evidence/reviewed-images.json) distinguishes actual base contents from planned remediation.

Alternative Alpine and Chainguard images were rejected. In particular, the modern Chainguard advisory feed exposed unfixed core-package findings that its legacy security feed omitted. The [rejection evidence](evidence/rejected-chainguard-candidates.json) records that result; those images are not selected.

The frontend recipe pins pnpm by SHA-256 using Docker's checksum-checked remote ADD. It disables installation scripts, pnpmfile hooks, automatic peer installation, runtime installation and package-manager switching. Its isolated project store stays inside the copied node_modules tree. The original manifests, npm lock and uv lock remain unchanged from imported commit `8c4eb3b768138125edbec9b94339a2296cd29353`. The backend retains pinned uv, locked installation, no source builds and disabled automatic Python downloads.

The retained Node and Python versions satisfy the original dependency declarations and retain their original platform choices. Node also satisfies pnpm's declared engine requirement. The pnpm lock reader and headless graph behavior were inspected statically; actual installer acceptance and the OS package transaction remain untested.

## Controls retained

- Loopback-only published ports, local trusted hosts, origin checks, explicit Vite proxy target and disabled Vite CORS.
- Non-root services, read-only root filesystems and precise read-only source mounts.
- Dropped capabilities, no-new-privileges, memory/CPU/process limits, bounded tmpfs/logs and an internal network.
- One bounded multipart upload, UTF-8 JSON parsing without executing content or opening supplied paths, text-only rendering and no-store/nosniff responses.
- Flask debugger disabled; reload retained for local development.
- Narrow build contexts exclude credentials, personal files, host configuration and sockets.

The browser uploads to the same-origin API; Vite forwards only to the local backend. The app has no external telemetry. Audit queries contact public registries and advisory services. A future authorized build would fetch the pinned image, installer and dependency artifacts without forwarding host credentials.

Uploads may spool into bounded tmpfs. Browser memory, host swap and crash handling remain outside that promise. Internal Docker networking blocks external routing but is not proof of isolation from every host bridge service. Use sample data for any later authorized validation.

## Static checks and execution authorization

The preflight verifies the reviewed snapshot, dependency artifact/advisory coverage, image metadata and inventory consistency, exact patch targets and dependency closure, retained script-review evidence, installer identity/advisory coverage, the independently reconstructed frontend graph, exact installation recipes and rendered Compose restrictions.

It reports `staticReviewPass` independently. The current result remains false because of the residual glibc findings, even when the structural checks pass. It always reports `status: blocked` and `buildApprovalGranted: false` under the current no-build instruction, even after a future technical review clears. It never emits an approval value or invokes a build. Dockerfile guards prevent accidental installation but are not a hostile-code sandbox or an unbypassable authorization system.

Changing a status flag or refreshing hashes cannot substitute for review. Missing, stale, changed or incomplete evidence must fail. The [verification record](VERIFICATION.md) and [machine record](evidence/static-verification.json) state exactly which checks completed.

## Evidence limits

Digest verification establishes exact downloaded bytes, not absence of malicious or undisclosed behavior. Image signing identities were not independently verified. Advisory coverage is limited to the published databases, the reported findings and detected components; this is not a claim that every OS vulnerability is fixed. Native binaries were not reverse engineered. The recipe's patch installation and removal of inherited tooling have not been observed in a built filesystem.

No installation, runtime, UI, network-isolation, load, HMR or escape test has run. Those require a separate later instruction and refreshed evidence. Public deployment requires a separate design and authorization.
