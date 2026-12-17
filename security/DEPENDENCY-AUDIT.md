# Dependency audit evidence

The dependency-only check passed on December 16, 2026. This is one prerequisite for the separate build gate; it does not authorize a build or declare the entire environment safe.

The audited application inputs remain identical to commit `8c4eb3b768138125edbec9b94339a2296cd29353`. The checker compares the current manifests and locks against that Git revision, records their SHA-256 hashes, and checks again for changes after downloads and advisory queries complete. Neither manifest nor lockfile was edited.

| Check | Result |
| --- | --- |
| Frontend lock locations | 134, representing 133 distinct package/version archives |
| npm registry metadata and locked integrity | Every archive URL and SHA-512 matched |
| Python packages | Seven, with all 103 locked artifacts checked |
| Python artifacts | All 96 wheels and seven source distributions downloaded; URLs, SHA-256 and sizes matched PyPI and the lock |
| Downloaded bytes | 218,611,296 |
| Additional npm versions identified in bundled manifests/source labels | 105 |
| OSV and npm advisory responses | No matches for the queried application and detected embedded versions |
| Unsafe archive members or duplicate member paths, including normalized aliases | None found |
| npm installation hooks or implicit root binding.gyp installers | None found |
| Python automatic startup hooks | No .pth or sitecustomize/usercustomize source, bytecode, native-module or package hooks found |
| Wheel RECORD checks | Exactly one complete RECORD per wheel; payload hashes, sizes, member coverage and narrowly scoped signature exceptions passed |
| Input changes during this check | None |
| Audit-boundary regression tests | 12 passed |

The downloads were made by a local standard-library Python checker. The follow-up audit rechecked all cached archive bytes under the stricter checker and refreshed registry metadata and advisory queries. Each complete raw archive was checked against the reviewed lock before any tar or ZIP parsing. Archive contents were inspected in memory; they were never extracted, imported, installed or executed. The test suite uses synthetic inert archives to check unsafe paths, links, duplicate path aliases, incomplete wheel records, startup hooks, unapproved origins and checksum rejection. The preflight separately compares report identities and artifact coverage against the actual lockfiles and rejects missing or substituted advisory queries.

Flask's declared `flask = flask.cli:main` console command and Jinja's `babel.extractors` registration were manually reviewed and explicitly allowed. They are entry points invoked by their consumers, not automatic Python startup hooks. DefinitelyTyped packages use their own top-level archive directory names, which the checker accepts only when the root package manifest has the exact locked identity. The optional macOS fsevents package has no installation script in the actual checked archive despite its lock metadata flag.

The machine-readable source is [dependency-audit.json](evidence/dependency-audit.json). It contains per-artifact identity, hash and path results, each advisory query/response, source hashes, and the audit-tool hash. The reusable checker is [audit_dependencies.py](tools/audit_dependencies.py). Run its focused boundary checks with `python -I security/tools/test_audit_dependencies.py`. Running the auditor itself performs network queries and writes evidence; it does not install dependencies.

Raw verified downloads reside under ignored `security/quarantine/packages`. They are data, not an installed environment. A future build must independently enforce the reviewed manifests/locks and hashes, preserve the no-install-scripts and no-source-build rules, and use separately approved container/tool images. This report never exempts installer, OS or image findings from review.

Limits: native binaries were integrity checked, not reverse engineered. Embedded component detection uses published package manifests and source labels and does not reconstruct every statically linked Rust/C component. Advisory databases can be incomplete. No dependency code ran, and no runtime networking, load or application behavior was tested. A passing report is evidence about these exact bytes, not proof that all upstream code is defect-free.

Reference behavior: npm documents that [`npm ci`](https://docs.npmjs.com/cli/v11/commands/npm-ci/) fails on manifest/lock disagreement and supports `--ignore-scripts`. uv documents [`--locked`](https://docs.astral.sh/uv/concepts/projects/sync/) as refusing automatic lock changes. These flags complement the hash-first checks; they do not replace image and installer safety requirements.
