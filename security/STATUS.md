# Safety status: source fixes verified, remote-only execution authorized

Reassessed December 20, 2026. Upstream: https://github.com/daleshort/QuilterScaffold

The source recipes address the known findings described below. The source-only reassessment was completed before any build, dependency installation or application execution. The user subsequently authorized development and execution inside a private GitHub Codespace, while retaining the prohibition on the user's PC. See [the remote development record](REMOTE-DEVELOPMENT.md) for that separate scope and current runtime status. The [latest reassessment](REASSESSMENT.md) records the refreshed checks and additional Python finding; the [December 17 verification record](evidence/static-verification.json) remains historical evidence. Static evidence does not prove runtime safety or exclude undisclosed defects.

## Findings and fixes

| Finding | Source fix | Verification |
| --- | --- | --- |
| CPython runtime CVE-2026-124249 was missed by the earlier package-only coverage | Add the exact official Python 3.13 cookie-policy backport to the shared base recipe and remove stale bytecode | Fresh upstream-runtime advisory query, exact image-source/tag comparison, checksum-pinned official replacement and independent AST/recipe verification; [unapplied backport plan](evidence/python-backport-plan.json) |
| Three unresolved glibc advisories | Replace both Debian bases with exact official Alpine images using musl; select musl native dependencies | Complete retained package, filesystem and ELF inventories; two native addons and seven wheels; [component-removal proof](evidence/glibc-removal-review.json) |
| Alpine BusyBox and SQLite packages lag published fixes | Pin four signed APK archives by SHA-256; apply the required subset in a network-disabled stage inherited by dependency and runtime stages | Signed index/control authentication, payload hashes, dependency/world closure, upgrade-script review, and [projected OS advisory review](evidence/alpine-os-advisories.json) |
| Inherited JavaScript installers contain affected parsers | Remove inherited npm, pnpm, corepack and yarn; use exact reviewed pnpm only in the dependency stage | Archive integrity and 430 detected component identities queried against npm and OSV; [installer evidence](evidence/reviewed-installer.json) |
| uv and inherited pip contain bundled components with advisory matches | Remove uv from the image graph and pip/ensurepip from the Python base recipe | [Removed-tooling inventory](evidence/removed-tooling-advisories.json); exact recipe checks prevent reintroduction |
| Installer replacement could change dependencies or run package hooks | Use the original locked versions, a verified pnpm graph, and a restricted offline seven-wheel installer | Independent artifact/graph comparisons, complete wheel RECORD validation, parser-only acceptance of the actual wheels, and synthetic rejection tests |

The glibc findings are CVE-2026-146838, CVE-2026-146837 and CVE-2026-145112. They remain unresolved in the historical Debian evidence. The new recipes remove glibc instead of treating locale settings as a complete fix. The removal verifier independently checks exact image digests, raw APK databases, all filesystem paths, all 132 ELF records and selected musl artifacts. It rejects a return to the Debian bases, missing inventory coverage, or a glibc dependency.

Node remains version 24.24 and Python remains version 3.13.18. The selected Alpine bases contain musl. Their captured base inventories retain the older BusyBox and SQLite versions; the later remote build applied the reviewed patches. The transaction uses only checksum-pinned, signed local APKs, disables networking and repositories during installation, runs the reviewed upgrade scripts, and checks exact installed versions. The running remote Node and Python package sets match all 19 and 29 projected entries respectively, and the patched file hashes match. Published Alpine advisories and 40 distinct OSV binary/source identities returned no remaining findings for the projected versions; vulnerable-version controls returned the expected advisories. Database coverage is not a guarantee against unknown issues.

The fresh OSV query explicitly identifies Python 3.13.18 as affected by CVE-2026-124249. The exact base file has the vulnerable ordering. The raw finding remains in the evidence; it is not relabeled as an unaffected version. The recipe overlays the official same-branch fix, changing only cookie-policy enforcement before expired-cookie deletion. The remote runtime now contains the exact reviewed replacement hash and no stale cookiejar bytecode. Cookie-policy behavioral regression tests remain separate from that installed-byte verification. No observed upload-path use of that module was found, but that observation is not used to waive the finding.

The backend installer has no resolver, network client, package hooks, generated entry points or bytecode compilation. Docker downloads the seven exact audited wheels with checksum and read-permission settings. The installer checks every archive before parsing, validates all wheel records before writing anything, and writes only into an empty virtual environment. The runtime invokes Flask through Python's module entry point. The installer and wheel archives are not copied into the runtime stage.

The frontend recipe disables installation scripts, pnpmfile hooks, automatic peer installation, runtime downloads and package-manager switching. The project-local isolated dependency layout is preserved. The original package.json, package-lock.json, pyproject.toml and uv.lock remain unchanged from imported commit `8c4eb3b768138125edbec9b94339a2296cd29353`. The uv lock remains a version/artifact record; the uv executable is no longer used.

## Controls retained

- Loopback-only published ports, trusted hosts, same-origin checks, restricted Vite proxying and disabled Vite CORS.
- Non-root services, read-only root filesystems and precise read-only source mounts.
- Dropped capabilities, no-new-privileges, memory/CPU/process limits, bounded tmpfs/logs and an internal network.
- One bounded multipart upload, UTF-8 JSON parsing without executing content or opening supplied paths, text-only rendering and no-store/nosniff responses.
- Flask debugger disabled, with reload retained for local development.
- Narrow build contexts excluding credentials, host configuration, personal files and sockets.

The application has no external telemetry. Audit queries contact public registries and advisory services. A later authorized build would fetch the pinned public artifacts without forwarding host credentials. Uploads may spool into bounded tmpfs; browser memory, host swap and crash handling remain outside that promise. Internal Docker networking does not prove isolation from every host bridge service.

## Gate and evidence limits

The preflight rechecks the reviewed snapshot, complete dependency coverage, image metadata, glibc removal, patch authentication/closure, raw refreshed advisory coverage, the exact Python backport, the wheel plan, frontend graph, exact Docker recipes and rendered Compose restrictions. Changing a summary flag cannot substitute for those checks. Missing, changed, stale or incomplete proof fails. Compose proof covers its explicit files and sanitized environment only; any later launch must bind to those same inputs.

`staticReviewPass` describes the technical source review. The standalone preflight retains its historical `blocked` result and `buildApprovalGranted` remains false: it never grants execution permission. The remote launcher requires the technical review to pass and separately applies the user's later remote-only authorization. It does not permit local execution. The Dockerfile guards prevent accidental installation; they are not an unbypassable authorization mechanism.

Raw layers and package archives remain ignored quarantine data. Offline replay checks retained signed metadata and captured inventory evidence; replaying payload inspection requires downloading the exact artifacts and hashing them again. Digest verification identifies bytes, not intent. Registry image signing identities were not independently verified. Native binaries were inspected for metadata/linkage, not reverse engineered. Advisory coverage is limited to published databases and detected components.

The historical static review did not test container filesystems, package transactions, runtime/UI/network-isolation/load/HMR behavior or escape resistance. Only checks explicitly recorded in the remote development record can change that runtime status. Historical Debian, Chainguard and uv evidence is retained as the audit trail for superseded choices; it is not evidence that those components remain selected. Public deployment requires a separate design and instruction.
