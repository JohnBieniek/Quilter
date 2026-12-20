# Safety reassessment — December 20, 2026

The refreshed audit found a Python runtime vulnerability missed by the earlier review. The source recipe now includes its exact official backport. **Safe execution and full runtime equivalence have not been established.** No build, dependency installation, application import, container start or browser run was performed. The user's prohibition on building and running remains in force.

This reassessment started from source commit `ac268e9c704dbcb1998cd340866030c9f8429e74` and adds the narrow backport recipe and required advisory/backport verifiers. It supplements the December 17 evidence without changing its timestamps or claiming that the planned patches have actually been installed.

## Finding and source remediation

All **692 selected identity queries** completed: 643 distinct npm identities across application/embedded/installer components, seven Python packages, 40 projected Alpine identities, and two upstream runtime tags. Six OSV vulnerable-version controls, the npm control and separate Alpine feed controls responded correctly. The fresh feeds returned one selected match: **CVE-2026-124249 on CPython 3.13.18**. The issue allows a remote response to delete another domain's cookie from a shared client cookie jar before policy validation. It was already published; this review discovered a gap in the earlier runtime coverage. [Python advisory](https://mail.python.org/archives/list/security-announce@python.org/thread/Y6IKNZ2VZUS2L6CLQICSFUEMCLT7OLTY/)

The exact image contains the affected code. The new recipe pins the [official Python 3.13 backport](https://github.com/python/cpython/commit/56d893d8d44b75f2bd70d41d4a943346247d4603) by checksum and removes existing normal, optimized and legacy cookiejar bytecode. Source comparison confirms that the replacement changes only the intended cookie-policy behavior. Python and application package versions remain unchanged. The shared base stage supplies the fix to both dependency and runtime stages.

The raw advisory remains recorded as affecting the original runtime. No observed reference to cookiejar or urllib.request was found in the application upload path or 131 Python source files across its seven wheels; this is **not** used to dismiss the finding. The patch has not been applied or executed. See [raw advisory evidence](evidence/advisory-refresh-2026-12-20.json) and [the exact backport plan](evidence/python-backport-plan.json).

## Evidence reproduced

- All **162 static review-helper tests and seven advisory-helper checks passed** after the changes. These use inert fixtures and source data; they do not run the application or its dependencies.
- The strengthened preflight returned `staticReviewPass: true` with no static blockers. It independently replays the fresh raw advisory responses and exact backport proof. Its overall result remains `blocked`, with `buildApprovalGranted: false`, because execution is prohibited.
- All **236 retained application dependency archives**, totaling 218,611,296 bytes, still match the reviewed hashes and sizes.
- All **12 retained base/tooling archives**, totaling 83,220,856 bytes, still match: seven unique compressed image layers, the pnpm archive and four signed OS patch archives. Shared layers are counted once. This recheck treated archives as opaque bytes; the existing inventory, signature and patch-plan checks were replayed separately by preflight.
- The original four application manifests/locks remain unchanged. The backend JSON decoding, validation and text-return statements have identical parsed syntax to the imported baseline. The frontend upload component is identical except for stricter fetch options.
- Independent source reviews found no additional confirmed defect in the wheel installer, selected Docker recipes or upload/display path. This is a review finding, not evidence of successful execution.

The machine-readable records are [the final static verification](evidence/post-remediation-static-verification.json), [the initial replay before the new finding](evidence/reassessment-2026-12-20.json), [dependency archive hashes](evidence/artifact-recheck-2026-12-20.json), and [base/tooling archive hashes](evidence/base-artifact-recheck-2026-12-20.json).

## Functionality preserved and intentionally restricted

The intended normal workflow remains one UTF-8 JSON upload, up to 10 MiB, followed by a text display. The original dependency versions and that processing/display logic are preserved.

Complete workflow equivalence is not claimed. The hardened configuration adds same-origin and multipart checks, fixes local ports, restricts source mounts and writable paths, disables outbound networking and the Flask debugger, serializes Flask requests, disables Vite environment-file loading, and selects amd64 containers. Existing workflows that depend on those removed capabilities will behave differently.

The frozen pnpm installation, wheel placement and virtual environment, signed APK transaction, native module loading, HMR/reload, browser rendering and boundary-size uploads have not run. Source inspection found no confirmed startup blocker, but cannot establish that these work together in a resulting image.

## Scope of the Compose proof

Preflight renders the explicit `docker-compose.yml` with `security/empty.env`, a sanitized process environment and an empty Docker CLI configuration. Only that effective configuration was reviewed. The checkout currently contains no root override or environment file.

An ordinary later `docker compose up` could load another Compose file, an override or ambient environment settings that this check did not inspect. The README now states this boundary explicitly. **Before any future execution authorization, the launch must be bound to the same explicit files and reviewed environment, and its effective configuration must be checked again.** There is no authorized launch path in this reassessment; the execution gate remains blocked.

## What remains unproved

Artifact identity, published-advisory checks and code inspection do not establish the absence of malicious or undisclosed behavior. Registry image signing identities, arbitrary native binary behavior, the host kernel and Docker Engine are not independently proven safe here.

The resulting installed files, actual service privileges, filesystem write denial, loopback/LAN/outbound restrictions, host bridge reachability, resource limits, application tests and UI behavior require later authorized isolated execution. None is marked passed. The outstanding work is listed in [the verification record](VERIFICATION.md).
