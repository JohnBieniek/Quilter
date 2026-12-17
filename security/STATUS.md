# Safety status: build blocked

Reviewed December 16, 2026. Upstream: https://github.com/daleshort/QuilterScaffold

Imported commit: `8c4eb3b768138125edbec9b94339a2296cd29353`. Work lives on the separate `safety-hardening` branch. The frontend and backend dependency manifests and lockfiles are unchanged from that commit.

## Outstanding conditions

| Area | Verified finding | Required before build |
| --- | --- | --- |
| Node base OS | Installed glibc and libzstd lag the published security fixes | Review a patched immutable base, or complete a separately verified exact-package remediation plan |
| Python base OS | Installed glibc, libzstd, and OpenSSL lag the published fixes | Review a patched immutable base, or complete a separately verified exact-package remediation plan |
| npm installer | The image's npm and the latest published npm archive still bundle affected tar, glob, and minimatch | Verify a compatible patched installer distribution or thoroughly review an installer replacement |

These are actual findings in the selected image contents, not assumptions based on old tags. Manifest, config, and layer hashes were verified without running the images. Alternate official slim bases were checked and retained OS findings. Signed Debian snapshot metadata includes the OS fixes, but patch availability does not demonstrate a safe, dependency-complete upgrade transaction. No transaction has been applied or tested. Replacing npm's internal parser packages across incompatible major versions was not accepted as a fix.

Exact versions, image digests, primary sources, and evidence paths are in [reviewed-images.json](evidence/reviewed-images.json). `buildApproved` remains false. Image pins in the Dockerfiles identify inspected candidates; they do not mean those images are approved.

## Continued static review

The follow-up review found weaknesses in the checking tools themselves. Rendered Compose options now require explicit allowlists, and dependency evidence must cover the actual lockfile identities, artifact hashes, locations, and advisory queries. Removing inventory rows and adjusting their totals cannot make an incomplete report pass. Wheel inspection requires complete RECORD coverage with verified hashes and sizes, rejects duplicate path aliases, and catches importable startup hooks beyond plain Python source files.

The frontend runtime stage now has its own accident guard before its first instruction that runs a command; build stages can be scheduled independently. This was checked statically, without asking Docker to build anything. A guard still executes inside a base image and is not a hostile-code sandbox.

The saved image manifests and configs had been reformatted, so their bytes did not reproduce the registry hashes. They have been fetched again from the official registries at the same immutable digests, verified before saving, and protected against line-ending conversion. The offline metadata verifier checks the index-to-manifest-to-config hash chain, descriptor sizes, platform/version, and recorded layer inventory consistency. It does not re-prove the earlier layer inspection or inspect native binary behavior. The [verification record](VERIFICATION.md) gives the completed checks and remaining limits. Passing helper tests do not clear the OS or npm findings. This task does not authorize any build or application execution.

## Changes prepared

| Original recommendation | Implementation and verification |
| --- | --- |
| Isolate the source and keep secrets away | Separate checkout; narrow build contexts; credential/key exclusions; no home, socket, secret, or SSH mounts; sample JSON provided |
| Upgrade and pin uv | Selected immutable uv release is outside the reported affected ranges; image hashes verified; available only in the dependency stage |
| Keep reviewed dependency graphs | Original lockfiles preserved; 133 npm archives and 103 Python artifacts matched hashes before archive inspection; advisory queries recorded |
| Disable install hooks and source builds | Non-root dependency stages use `npm ci --ignore-scripts --no-audit --no-fund` and `uv sync --locked --no-build --no-dev`; automatic Python downloads disabled |
| Disable Flask debugger | Explicit no-debugger and debug-off settings; reload retained; single-threaded requests limit concurrent parsing |
| Keep services local | Fixed loopback publishes, local trusted hosts, browser origin checks, explicit proxy allowlist, disabled Vite CORS |
| Prevent container changes to source | Non-root services, read-only root filesystems, precise read-only source mounts |
| Bound resources and privileges | Dropped capabilities, no-new-privileges, memory/CPU/process limits, bounded tmpfs and logs; internal network |
| Bound uploads and rendering | Existing file limit preserved; one multipart file, limited multipart buffering, custom browser header, no credential forwarding, text-only rendering, no-store/nosniff responses |
| Review changes before running | Preflight compares reviewed hashes/evidence and rendered Compose settings; stale or missing evidence fails; ordinary startup has an accidental-start guard |
| Refresh base images and npm | **Unresolved; build remains blocked** |

The written configuration has been statically reviewed and Compose rendering has been checked. It has not been validated by running this application. No builds, package installations, application imports, container starts, or runtime tests have occurred.

## Calls and data handling

The first-party browser code uploads to the same-origin `/api/upload` endpoint. Vite proxies only to the reviewed local backend. The backend decodes UTF-8 and parses JSON without executing its contents, opening paths from it, or fetching URLs from it. React displays the returned text. Development also uses local module requests and a local HMR websocket.

A future dependency build would contact the pinned image registries and public npm/PyPI artifact services. No host credentials are forwarded. The static audit separately contacted official package registries, OSV, npm's advisory API, and signed Debian metadata. Those audit calls are not application telemetry.

Larger multipart files may spool into the backend's bounded `/tmp` tmpfs. The application does not persist uploads, but host swap, process memory, the browser, and crash handling remain outside that promise. Only use sample data. The interactive debugger is disabled; ordinary server exceptions may still produce local log tracebacks. Internal Docker networking blocks external routing; it does not prevent access to every service on the host's bridge gateway. Containers are not a complete hostile-code sandbox.

## How this can be cleared

Resolve the three findings with verifiable artifacts and a reviewed installation plan, update the immutable pins and image evidence, refresh dependency/advisory checks, and review the complete resulting diff. Recreate `evidence/reviewed-inputs.json` from the reviewed files using `reviewed_hash`: exact SHA-256 for registry metadata, signed releases, and OS status inventories; LF-normalized SHA-256 for other text. Do not merely change a status flag or regenerate hashes to conceal an unreviewed change. Evidence must be current, complete, and internally consistent before the preflight can pass.

The preflight has no build option and never emits an approval value. A later build workflow must invoke it successfully before supplying the Compose accident-guard value. Direct Docker commands bypass the review procedure and must not be used as a workaround. Because the current evidence is blocked, no build/run workflow has been enabled.

Any future build requires a separate instruction after the prerequisites clear. The [deferred verification checklist](VERIFICATION.md) describes the runtime evidence still missing; none of it is authorized by this static-only task. Docker runtime support and daemon state must be checked at that later time.

Public deployment requires a separate design with production servers, TLS, access control, request/logging policy, and removal of development source mounts/reload/installers. No public exposure is authorized by this local scaffold setup.

## Limits of the evidence

Static archive inspection and empty advisory results do not prove packages are free of malicious behavior or undisclosed flaws. Native binaries were hash-checked, not reverse engineered. No live traffic, UI, load behavior, HMR, OS transaction, or container escape testing has been claimed. The evidence supports the stated checks and the decision to keep builds blocked.
