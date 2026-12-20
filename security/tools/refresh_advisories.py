"""Supplemental published-advisory refresh; standard library and inert JSON only.

Never installs, imports application/dependency code, runs binaries, or changes the
reviewed snapshot. Response bodies are retained for independent replay. This is
a database coverage observation, not build approval or proof of defect absence.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
OSV = "https://api.osv.dev/v1/querybatch"
NPM = "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk"
ALPINE = "Alpine:v3.25"
MAX_BYTES = 32 * 1024 * 1024
FILES = [
    "security/evidence/dependency-audit.json",
    "security/evidence/reviewed-installer.json",
    "security/evidence/alpine-osv-queries.json",
    "security/evidence/alpine-os-advisories.json",
    "security/evidence/alpine-patch-plan.json",
    "security/evidence/node-amd64-verified-inventory.json",
    "security/evidence/python-amd64-verified-inventory.json",
    "security/evidence/alpine-runtime-compatibility.json",
    "security/evidence/alpine-v3.25-main-security.json",
    "security/evidence/alpine-v3.25-community-security.json",
    "security/evidence/reviewed-inputs.json",
    "security/tools/verify_alpine_patch_plan.py",
    "security/tools/refresh_advisories.py",
    "frontend/package.json", "frontend/package-lock.json",
    "frontend/pnpm-lock.yaml", "frontend/pnpm-workspace.yaml",
    "frontend/Dockerfile", "backend/Dockerfile",
    "backend/pyproject.toml", "backend/uv.lock",
    "backend/wheel-install-plan.json", "docker-compose.yml",
]


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key: " + key)
        result[key] = value
    return result


def parse(raw):
    return json.loads(raw, object_pairs_hook=json_object)


def query(ecosystem, name, version):
    if not all(isinstance(x, str) and x for x in (ecosystem, name, version)):
        raise ValueError("Incomplete package identity")
    return {"package": {"ecosystem": ecosystem, "name": name}, "version": version}


def key(item):
    return item["package"]["ecosystem"], item["package"]["name"], item["version"]


def unique_rows(rows):
    result = {}
    for row in rows:
        identity = row["name"], row["version"]
        if identity in result:
            raise ValueError("Duplicate component identity")
        result[identity] = row
    return result


def projected_inventory(inventories, plan):
    output = []
    for image, inventory in inventories.items():
        rows = inventory["installedApkPackages"]
        if len({row["name"] for row in rows}) != len(rows):
            raise ValueError("Duplicate installed Alpine package")
        replacements = set(plan["images"][image]["packageNames"])
        if not replacements <= {row["name"] for row in rows}:
            raise ValueError("Patch plan adds unaccounted package")
        if plan["images"][image]["imageDigest"] != inventory["image"].split("@", 1)[1]:
            raise ValueError("Patch plan image mismatch")
        for row in rows:
            name, version, origin = row["name"], row["version"], row["origin"]
            if name in replacements:
                replacement = plan["packages"][name]
                info = replacement["pkginfo"]
                if replacement["name"] != name or info["pkgname"] != name or info["pkgver"] != replacement["version"]:
                    raise ValueError("Patch metadata identity mismatch")
                version, origin = info["pkgver"], info["origin"]
            if not origin and name != ".python-rundeps":
                raise ValueError("Unclassified origin-less Alpine package")
            output.append({"image": image, "name": name, "origin": origin,
                           "installedVersion": row["version"], "projectedVersion": version,
                           "patchSelected": name in replacements})
    return sorted(output, key=lambda row: (row["image"], row["name"]))


def verify_snapshot_bindings(snapshots, reviewed):
    excluded = {"security/tools/refresh_advisories.py", "security/evidence/reviewed-inputs.json"}
    for name, captured in snapshots.items():
        if name not in excluded and reviewed["files"].get(name) not in (captured["sha256"], captured["normalizedSha256"]):
            raise ValueError("Input no longer matches reviewed snapshot: " + name)


def collect(root):
    snapshots, data = {}, {}
    for name in FILES:
        raw = (root / name).read_bytes()
        snapshots[name] = {"sha256": digest(raw), "bytes": len(raw),
                           "normalizedSha256": digest(raw.replace(b"\r\n", b"\n"))}
        if name.endswith(".json"):
            data[name.rsplit("/", 1)[-1]] = parse(raw.decode("utf-8-sig"))
    verify_snapshot_bindings(snapshots, data["reviewed-inputs.json"])
    audit, installer = data["dependency-audit.json"], data["reviewed-installer.json"]
    for name, captured in audit["inputs"].items():
        if snapshots[name]["normalizedSha256"] != captured["normalized_sha256"]:
            raise ValueError("Current manifest or lock differs from dependency audit: " + name)
    recipe = (root / "frontend/Dockerfile").read_text(encoding="utf-8")
    expected_add = "ADD --checksum=sha256:" + installer["archive"]["sha256"] + " " + installer["archive"]["url"] + " /tmp/pnpm.tgz"
    if recipe.splitlines().count(expected_add) != 1:
        raise ValueError("Selected installer recipe differs from reviewed archive")
    selected, categories = {}, {}

    def add(q, category, source, pointer):
        identity = key(q)
        selected.setdefault(identity, {"query": q, "references": []})["references"].append(
            {"category": category, "source": source, "pointer": pointer})
        categories.setdefault(category, set()).add(identity)

    for field, ecosystem in (("npm", "npm"), ("embedded_npm_components", "npm"), ("python", "PyPI")):
        unique_rows(audit[field])
        for index, row in enumerate(audit[field]):
            add(query(ecosystem, row["name"], row["version"]), "application-" + field,
                "security/evidence/dependency-audit.json", f"/{field}/{index}")
    previous_queries = {key(row["query"]) for row in audit["advisories"]["osv"]}
    if previous_queries != set(selected):
        raise ValueError("Application identities disagree with prior advisory coverage")
    unique_rows(installer["components"])
    if len(installer["components"]) != installer["componentCount"]:
        raise ValueError("Installer component count mismatch")
    if (installer["name"], installer["version"]) not in unique_rows(installer["components"]):
        raise ValueError("Installer root missing from detected components")
    for index, row in enumerate(installer["components"]):
        add(query("npm", row["name"], row["version"]), "installer",
            "security/evidence/reviewed-installer.json", f"/components/{index}")

    inventories = {image: data[image + "-amd64-verified-inventory.json"] for image in ("node", "python")}
    projected = projected_inventory(inventories, data["alpine-patch-plan.json"])
    for index, row in enumerate(projected):
        for name in sorted({row["name"], row["origin"]} - {None, ""}):
            if row["origin"]:
                add(query(ALPINE, name, row["projectedVersion"]), "alpine-projected",
                    "derivedProjectedInventory", f"/{index}")
    old_os = data["alpine-os-advisories.json"]
    old_projection = {(image, row["package"], row["origin"], row["installedVersion"], row["projectedVersion"])
                      for image, rows in old_os["coverage"].items() for row in rows}
    if old_projection != {(row["image"], row["name"], row["origin"], row["installedVersion"], row["projectedVersion"]) for row in projected}:
        raise ValueError("Derived inventory disagrees with reviewed projected inventory")
    prior = data["alpine-osv-queries.json"]
    indexes = set(prior["positiveControlIndexes"])
    if len(indexes) != len(prior["positiveControlIndexes"]) or not indexes <= set(range(len(prior["queries"]))):
        raise ValueError("Invalid prior positive-control indexes")
    if {key(q) for i, q in enumerate(prior["queries"]) if i not in indexes} != categories["alpine-projected"]:
        raise ValueError("Projected Alpine OSV coverage changed")
    if len(categories["alpine-projected"]) != prior["identityCount"]:
        raise ValueError("Projected Alpine identity count mismatch")
    controls = [{"query": prior["queries"][i], "purpose": "retained-vulnerable-Alpine-version",
                 "expectedMinimumIds": sorted(v["id"] for v in prior["response"]["results"][i].get("vulns", []))}
                for i in sorted(indexes)]
    controls += [{"query": query("npm", "lodash", "4.17.20"), "purpose": "npm-response-positive-control"},
                 {"query": query("PyPI", "jinja2", "3.1.4"), "purpose": "PyPI-response-positive-control"}]
    runtime = []
    for image, repo, control_tag in (("node", "https://github.com/nodejs/node.git", "v24.0.0"),
                                     ("python", "https://github.com/python/cpython.git", "v3.13.0")):
        version = inventories[image]["runtime"]["version"]
        q = query("GIT", repo, "v" + version)
        add(q, "runtime-upstream-tag", f"security/evidence/{image}-amd64-verified-inventory.json", "/runtime/version")
        runtime.append({"image": image, "version": version, "query": q,
                        "controlQuery": query("GIT", repo, control_tag),
                        "coverage": "OSV Git-tag matching only; not a complete runtime or vendored-library vulnerability inventory"})
        controls.append({"query": query("GIT", repo, control_tag), "purpose": "runtime-tag-coverage-probe"})
    if set(selected) & {key(row["query"]) for row in controls}:
        raise ValueError("Positive controls overlap selected identities")
    return snapshots, sorted(selected.values(), key=lambda row: key(row["query"])), controls, projected, runtime, {
        name: len(values) for name, values in categories.items()}


# Same bounded APK ordering as the reviewed first-party verifier; its source hash
# is bound above. No apk process or package-manager code is executed.
def version_tokens(version):
    suffixes = ["alpha", "beta", "pre", "rc", "", "cvs", "svn", "git", "hg", "p"]
    pattern = r"([0-9]+(?:\.[0-9]+)*)([a-z]?)(?P<suffix>(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*)(?:~([0-9a-f]+))?(?:-r([0-9]+))?"
    match = re.fullmatch(pattern, version)
    if not match:
        raise ValueError("Unsupported Alpine version: " + version)
    numbers, letter, suffix, commit, revision = match.groups()
    result = [(0 if i == 0 else 1, value) for i, value in enumerate(numbers.split("."))]
    if letter:
        result.append((2, letter))
    for name, number in re.findall(r"_([a-z]+)([0-9]*)", suffix):
        result.append((3, suffixes.index(name)))
        if number:
            result.append((4, number))
    if commit:
        result.append((5, commit))
    if revision is not None:
        result.append((6, revision))
    for kind, value in result:
        if kind in (0, 1, 4, 6) and int(value) >= 2**64:
            raise ValueError("Alpine version overflow")
    return result + [(7, "")]


def compare_versions(left, right):
    for (ka, va), (kb, vb) in zip(version_tokens(left), version_tokens(right)):
        if ka != kb:
            if ka == 3 and va < 4:
                return -1
            if kb == 3 and vb < 4:
                return 1
            return 1 if ka < kb else -1
        if ka in (0, 4, 6) or ka == 1 and not (va.startswith("0") or vb.startswith("0")):
            va, vb = int(va), int(vb)
        if va != vb:
            return 1 if va > vb else -1
    return 0


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Advisory endpoint redirected")


def allowed_url(url):
    parts = urllib.parse.urlsplit(url)
    return parts.scheme == "https" and not parts.query and not parts.fragment and (
        url in (OSV, NPM, "https://secdb.alpinelinux.org/v3.25/main.json",
                "https://secdb.alpinelinux.org/v3.25/community.json") or
        parts.netloc == "api.osv.dev" and re.fullmatch(r"/v1/vulns/[A-Za-z0-9._-]+", parts.path))


def remote(url, payload=None):
    if not allowed_url(url):
        raise ValueError("Endpoint outside public advisory allowlist")
    captured = {"url": url, "method": "POST" if payload is not None else "GET", "request": payload,
                "requestedAt": utc(), "attempts": []}
    encoded = canonical(payload) if payload is not None else None
    for attempt in range(2):
        try:
            request = urllib.request.Request(url, data=encoded, headers={
                "Accept": "application/json", "Content-Type": "application/json",
                "User-Agent": "QuilterScaffold-advisory-refresh/1"})
            with urllib.request.build_opener(NoRedirect).open(request, timeout=30) as response:
                raw = response.read(MAX_BYTES + 1)
                if len(raw) > MAX_BYTES:
                    raise ValueError("Advisory response exceeds bound")
                text = raw.decode("utf-8")
                data = parse(text)
                if not isinstance(data, dict):
                    raise ValueError("Advisory response is not an object")
                captured.update({"completedAt": utc(), "httpStatus": response.status,
                                 "responseHeaders": {name: response.headers.get(name) for name in ("Date", "ETag", "Last-Modified") if response.headers.get(name)},
                                 "responseRaw": text, "responseSha256": digest(raw), "responseBytes": len(raw), "ok": True})
                return captured
        except (OSError, ValueError, urllib.error.URLError) as error:
            captured["attempts"].append({"at": utc(), "errorType": type(error).__name__, "message": str(error)[:500]})
            if attempt == 0:
                time.sleep(1)
    captured.update({"completedAt": utc(), "ok": False})
    return captured


def batch_results(captured, count):
    if not captured["ok"]:
        raise ValueError("Advisory request failed")
    data = parse(captured["responseRaw"])
    rows = data.get("results")
    if not isinstance(rows, list) or len(rows) != count:
        raise ValueError("Incomplete OSV response cardinality")
    for row in rows:
        if not isinstance(row, dict) or set(row) - {"vulns", "next_page_token"}:
            raise ValueError("Unexpected OSV result fields")
        if not isinstance(row.get("vulns", []), list):
            raise ValueError("Invalid OSV vulnerability list")
        for vuln in row.get("vulns", []):
            if not isinstance(vuln, dict) or not isinstance(vuln.get("id"), str) or not re.fullmatch(r"[A-Za-z0-9._-]+", vuln["id"]):
                raise ValueError("Invalid OSV identifier")
        if "next_page_token" in row and not isinstance(row["next_page_token"], str):
            raise ValueError("Invalid OSV page token")
    return rows


def check_secdb(captured, repository, projected, baseline=None, controls=()):
    if not captured["ok"]:
        raise ValueError("Alpine security database request failed")
    data = parse(captured["responseRaw"])
    if data.get("distroversion") != "v3.25" or data.get("reponame") != repository:
        raise ValueError("Alpine security database scope mismatch")
    if not isinstance(data.get("packages"), list) or not data["packages"]:
        raise ValueError("Alpine security database is empty or malformed")
    packages = {}
    for item in data["packages"]:
        package = item["pkg"]
        if package["name"] in packages:
            raise ValueError("Duplicate Alpine source package")
        packages[package["name"]] = package.get("secfixes", {})
        if not isinstance(packages[package["name"]], dict):
            raise ValueError("Invalid Alpine secfix mapping")
    baseline_checks = []
    if baseline is not None:
        previous = {row["pkg"]["name"]: row["pkg"].get("secfixes", {}) for row in baseline["packages"]}
        if not set(previous) <= set(packages):
            raise ValueError("Alpine feed lost retained source packages; review coverage before accepting")
        required = {row["origin"] for row in projected if row["origin"] in previous}
        required.update(row["query"]["package"]["name"] for row in controls if row["query"]["package"]["name"] in previous)
        # Community currently contains no selected runtime source package. A
        # retained nonempty sentinel still verifies this independent feed.
        sentinel = next((name for name, fixes in sorted(previous.items()) if fixes), None)
        if sentinel is None:
            raise ValueError("No retained security-feed sentinel")
        required.add(sentinel)
        for name in sorted(required):
            expected = {(fixed, advisory) for fixed, advisories in previous[name].items() for advisory in advisories}
            actual = {(fixed, advisory) for fixed, advisories in packages[name].items() for advisory in advisories}
            if not expected <= actual:
                raise ValueError("Alpine feed lost retained secfix facts: " + name)
            baseline_checks.append({"sourcePackage": name, "retainedFactCount": len(expected), "retainedFactsPresent": True})
    control_results = []
    for control in controls:
        q = control["query"]
        name = q["package"]["name"]
        if name not in packages:
            continue
        ids = {identifier for fixed, identifiers in packages[name].items()
               if compare_versions(q["version"], fixed) < 0 for identifier in identifiers}
        expected = {identifier.removeprefix("ALPINE-") for identifier in control.get("expectedMinimumIds", [])}
        if not ids or not expected <= ids:
            raise ValueError("Alpine feed vulnerable-version control failed: " + name)
        control_results.append({"query": q, "advisoryIds": sorted(ids), "expectedMinimumIds": sorted(expected), "controlResponsive": True})
    coverage, findings = [], []
    for row in projected:
        fixes = packages.get(row["origin"])
        checked = []
        if fixes is not None:
            for fixed, identifiers in fixes.items():
                if not isinstance(identifiers, list) or not all(isinstance(x, str) for x in identifiers):
                    raise ValueError("Invalid Alpine advisory identifiers")
                affected = compare_versions(row["projectedVersion"], fixed) < 0
                checked.append({"fixedVersion": fixed, "advisories": identifiers, "projectedVersionBelowFix": affected})
                if affected:
                    findings.extend({**row, "repository": repository, "fixedVersion": fixed, "advisory": identifier} for identifier in identifiers)
        coverage.append({"image": row["image"], "package": row["name"], "origin": row["origin"],
                         "projectedVersion": row["projectedVersion"], "sourcePresent": fixes is not None,
                         "virtualPackage": not row["origin"], "checks": checked})
    return {"repository": repository, "sourcePackageCount": len(packages), "coverage": coverage, "findings": findings,
            "retainedFeedChecks": baseline_checks, "positiveControls": control_results,
            "missingSelectedSourceEntries": sorted({row["origin"] for row in projected if row["origin"] and row["origin"] not in packages}),
            "coverageLimitation": "Missing source entries mean no secfix coverage from this repository, not demonstrated absence of defects."}


def head_commit(root):
    head = (root / ".git/HEAD").read_text().strip()
    if head.startswith("ref: "):
        ref = head[5:]
        if not re.fullmatch(r"refs/heads/[A-Za-z0-9_./-]+", ref) or ".." in ref:
            raise ValueError("Unsupported Git reference")
        head = (root / ".git" / ref).read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        raise ValueError("Unsupported Git commit identity")
    return head


def refresh(root, output):
    started = utc()
    snapshots, selected, controls, projected, runtimes, counts = collect(root)
    report = {"schemaVersion": 1, "startedAt": started, "gitCommit": head_commit(root),
              "method": "First-party Python standard library reads captured identities and public advisory JSON; no dependency execution or installation.",
              "inputs": snapshots, "categoryIdentityCounts": counts, "selected": selected,
              "positiveControls": controls, "projectedInventory": projected, "runtimes": runtimes,
              "requests": [], "errors": [], "alpineSecdb": [], "osvAdvisoryRecords": {},
              "execution": {"buildExecuted": False, "packagesInstalled": False, "applicationExecuted": False,
                            "thirdPartyCodeExecuted": False, "imageExecuted": False, "patchesApplied": False},
              "limitations": [
                  "Published advisory matching is not proof of absence of vulnerabilities, malicious code, or runtime defects.",
                  "All original application lock identities are queried, including platform variants not selected on linux/amd64.",
                  "Embedded component inventory is limited to the manifests and source labels detected in the prior reviewed evidence; no new binary inventory or reverse engineering is claimed.",
                  "Alpine package versions are projected from an unapplied patch plan. Original bases remain vulnerable until that exact transaction succeeds.",
                  "Alpine secdb publishes fixes and does not establish complete unfixed-issue coverage; source packages without secfixes are explicitly recorded.",
                  "Node and CPython are queried by upstream Git tags through OSV. Negative results do not establish exhaustive official runtime or bundled native component coverage.",
                  "This refresh neither revalidates the existing sqlite shell-only applicability assessment nor waives any new advisory match.",
                  "No build, deployment, installation, startup, runtime validation, or user approval is implied.",
              ],
              "apiDocumentation": ["https://google.github.io/osv.dev/post-v1-query/", "https://google.github.io/osv.dev/post-v1-querybatch/"]}
    work = []
    regular = [("selected", index) for index, row in enumerate(selected) if row["query"]["package"]["ecosystem"] != "GIT"]
    for offset in range(0, len(regular), 100):
        refs = regular[offset:offset + 100]
        work.append(("osv", refs, OSV, {"queries": [selected[i]["query"] for _, i in refs]}))
    # Isolate Git coverage probes so unsupported tags never invalidate package batches.
    for kind, rows in (("selected", selected), ("positiveControls", controls)):
        for index, row in enumerate(rows):
            if kind == "positiveControls" or row["query"]["package"]["ecosystem"] == "GIT":
                work.append(("osv", [(kind, index)], OSV, {"queries": [row["query"]]}))
    npm_payload = {}
    for row in selected:
        q = row["query"]
        if q["package"]["ecosystem"] == "npm":
            npm_payload.setdefault(q["package"]["name"], []).append(q["version"])
    npm_payload = {name: sorted(set(versions)) for name, versions in sorted(npm_payload.items())}
    work += [("npm-selected", None, NPM, npm_payload),
             ("npm-positive-control", None, NPM, {"lodash": ["4.17.20"]})]
    for repo in ("main", "community"):
        work.append(("secdb-" + repo, None, "https://secdb.alpinelinux.org/v3.25/" + repo + ".json", None))
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        captures = list(pool.map(lambda item: remote(item[2], item[3]), work))
    for (kind, refs, _, _), captured in zip(work, captures):
        request_index = len(report["requests"])
        report["requests"].append(captured | {"purpose": kind, "queryReferences": refs})
        try:
            if kind == "osv":
                for (group, index), result in zip(refs, batch_results(captured, len(refs))):
                    row = report[group][index]
                    row["requestIndexes"] = [request_index]
                    ids = {entry["id"] for entry in result.get("vulns", [])}
                    seen = set()
                    token = result.get("next_page_token")
                    while token:
                        if token in seen or len(seen) >= 32:
                            raise ValueError("OSV pagination did not terminate")
                        seen.add(token)
                        page = remote(OSV, {"queries": [row["query"] | {"page_token": token}]})
                        row["requestIndexes"].append(len(report["requests"]))
                        report["requests"].append(page | {"purpose": "osv-pagination", "queryReferences": [(group, index)]})
                        result = batch_results(page, 1)[0]
                        ids.update(entry["id"] for entry in result.get("vulns", []))
                        token = result.get("next_page_token")
                    row["advisoryIds"] = sorted(ids)
                    row["queryComplete"] = True
                    if group == "positiveControls":
                        row["controlResponsive"] = bool(ids) and set(row.get("expectedMinimumIds", [])) <= ids
            elif kind.startswith("npm-"):
                if not captured["ok"]:
                    raise ValueError("npm advisory request failed")
                result = parse(captured["responseRaw"])
                if set(result) - set(captured["request"]):
                    raise ValueError("npm returned an unqueried package")
                for name, entries in result.items():
                    if not isinstance(entries, list) or any(not isinstance(row, dict) or "id" not in row or "vulnerable_versions" not in row for row in entries):
                        raise ValueError("Invalid npm advisory response")
                report[kind] = {"requestIndex": request_index, "identityCount": sum(map(len, captured["request"].values())),
                                "result": result, "queryComplete": True}
            else:
                repo = kind[6:]
                baseline = parse((root / ("security/evidence/alpine-v3.25-" + repo + "-security.json")).read_bytes())
                secdb_controls = [row for row in controls if row["query"]["package"]["ecosystem"] == ALPINE]
                report["alpineSecdb"].append(check_secdb(captured, repo, projected, baseline, secdb_controls) | {"requestIndex": request_index})
        except (ValueError, KeyError, TypeError) as error:
            report["errors"].append({"requestIndex": request_index, "purpose": kind, "message": str(error)})
    all_ids = sorted({identifier for row in selected + controls for identifier in row.get("advisoryIds", [])})
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        records = list(pool.map(lambda identifier: remote("https://api.osv.dev/v1/vulns/" + identifier), all_ids))
    for identifier, captured in zip(all_ids, records):
        report["osvAdvisoryRecords"][identifier] = captured
        if not captured["ok"] or parse(captured["responseRaw"]).get("id") != identifier:
            report["errors"].append({"purpose": "osv-advisory-record", "id": identifier, "message": "Missing or mismatched full advisory record"})
    for row in controls:
        if row["purpose"] != "runtime-tag-coverage-probe" and not row.get("controlResponsive"):
            report["errors"].append({"purpose": "positive-control", "query": row["query"], "message": "Expected vulnerable-version response absent or incomplete"})
    if not report.get("npm-positive-control", {}).get("result", {}).get("lodash"):
        report["errors"].append({"purpose": "npm-positive-control", "message": "Expected vulnerable-version response absent"})
    for row in runtimes:
        control = next(item for item in controls if item["query"] == row["controlQuery"])
        row["positiveControlResponsive"] = control.get("controlResponsive", False)
        if not row["positiveControlResponsive"]:
            report["limitations"].append(row["image"] + " OSV Git-tag coverage was not established by its older-version probe.")
    drift = [name for name, captured in snapshots.items() if digest((root / name).read_bytes()) != captured["sha256"]]
    if drift:
        report["errors"].append({"purpose": "input-drift", "paths": drift})
    selected_matches = [{"query": row["query"], "advisoryIds": row["advisoryIds"], "references": row["references"]}
                        for row in selected if row.get("advisoryIds")]
    alpine_matches = [finding for repo in report["alpineSecdb"] for finding in repo["findings"]]
    report["summary"] = {
        "selectedIdentityCount": len(selected), "selectedQueriesCompleted": sum(row.get("queryComplete", False) for row in selected),
        "npmIdentityCount": sum(map(len, npm_payload.values())), "positiveControlCount": len(controls),
        "projectedPackageEntryCount": len(projected), "virtualPackageEntryCount": sum(not row["origin"] for row in projected),
        "osvSelectedMatches": selected_matches, "npmSelectedMatches": report.get("npm-selected", {}).get("result"),
        "alpineSecdbSelectedMatches": alpine_matches,
        "positiveControlAdvisoryIds": sorted({item for row in controls for item in row.get("advisoryIds", [])}),
        "errorCount": len(report["errors"]), "scope": "Selected identities and projected OS packages only; controls are excluded from selected matches."}
    matches = bool(selected_matches or alpine_matches or report.get("npm-selected", {}).get("result"))
    report["status"] = "incomplete" if report["errors"] else "advisories-detected" if matches else "no-published-matches-in-queried-scope"
    report["completedAt"] = utc()
    with output.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(json.dumps({"output": str(output), "status": report["status"], "counts": counts,
                      "selectedIdentityCount": len(selected), "errors": report["errors"],
                      "selectedOsvMatchCount": len(selected_matches), "selectedAlpineMatchCount": len(alpine_matches)}, indent=2))
    return 1 if report["errors"] else 0


class InertTests(unittest.TestCase):
    def test_duplicate_json_and_components_rejected(self):
        with self.assertRaises(ValueError):
            parse('{"results":[],"results":[]}')
        with self.assertRaises(ValueError):
            unique_rows([{"name": "x", "version": "1"}] * 2)

    def test_incomplete_batch_and_error_rows_rejected(self):
        for raw in ('{"results":[]}', '{"results":[{"error":"bad"}]}', '{"results":[{"vulns":[{}]}]}'):
            with self.assertRaises(ValueError):
                batch_results({"ok": True, "responseRaw": raw}, 1)
        self.assertEqual(batch_results({"ok": True, "responseRaw": '{"results":[{}]}'}, 1), [{}])

    def test_alpine_fix_boundary(self):
        rows = [{"image": "node", "name": "busybox-binsh", "origin": "busybox", "projectedVersion": "1.38.0-r13"}]
        data = {"distroversion": "v3.25", "reponame": "main", "packages": [{"pkg": {"name": "busybox", "secfixes": {"1.38.0-r13": ["EXAMPLE-fixed"], "1.38.0-r14": ["EXAMPLE-new"]}}}]}
        result = check_secdb({"ok": True, "responseRaw": json.dumps(data)}, "main", rows)
        self.assertEqual([row["advisory"] for row in result["findings"]], ["EXAMPLE-new"])
        self.assertLess(compare_versions("1.0_rc1-r9", "1.0-r0"), 0)
        self.assertGreater(compare_versions("1.0-r13", "1.0-r9"), 0)

    def test_url_allowlist(self):
        self.assertTrue(allowed_url(OSV))
        self.assertTrue(allowed_url("https://api.osv.dev/v1/vulns/GHSA-example"))
        for url in ("http://api.osv.dev/v1/querybatch", "https://api.osv.dev.evil/v1/querybatch", "https://api.osv.dev/v1/vulns/../query", "https://api.osv.dev/v1/querybatch?token=secret"):
            self.assertFalse(allowed_url(url))

    def test_secdb_empty_and_stripped_facts_rejected(self):
        baseline = {"distroversion": "v3.25", "reponame": "main", "packages": [{"pkg": {"name": "box", "secfixes": {"1-r2": ["EXAMPLE-fix"]}}}]}
        for packages in ([], [{"pkg": {"name": "box", "secfixes": {}}}]):
            data = baseline | {"packages": packages}
            with self.assertRaises(ValueError):
                check_secdb({"ok": True, "responseRaw": json.dumps(data)}, "main", [], baseline)

    def test_changed_current_input_is_rejected(self):
        snapshots = {"frontend/package.json": {"sha256": "changed", "normalizedSha256": "changed"}}
        with self.assertRaises(ValueError):
            verify_snapshot_bindings(snapshots, {"files": {"frontend/package.json": "reviewed"}})
        verify_snapshot_bindings(snapshots, {"files": {"frontend/package.json": "changed"}})

    def test_projected_inventory_not_original_or_extra(self):
        inventory = {"node": {"image": "library/node@sha256:example", "installedApkPackages": [{"name": "box", "version": "1-r1", "origin": "box"}]}}
        plan = {"images": {"node": {"imageDigest": "sha256:example", "packageNames": ["box"]}},
                "packages": {"box": {"name": "box", "version": "1-r2", "pkginfo": {"pkgname": "box", "pkgver": "1-r2", "origin": "box"}}}}
        self.assertEqual(projected_inventory(inventory, plan)[0]["projectedVersion"], "1-r2")
        plan["images"]["node"]["packageNames"].append("unexpected")
        with self.assertRaises(ValueError):
            projected_inventory(inventory, plan)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--output", type=pathlib.Path)
    args = parser.parse_args()
    if args.self_test:
        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(InertTests))
        return 0 if result.wasSuccessful() else 1
    output = args.output or ROOT / "security/evidence" / ("advisory-refresh-" + dt.datetime.now(dt.timezone.utc).date().isoformat() + ".json")
    if output.resolve().parent != (ROOT / "security/evidence").resolve() or not re.fullmatch(r"advisory-refresh-\d{4}-\d{2}-\d{2}\.json", output.name):
        parser.error("Output must be a new dated supplemental advisory-refresh evidence file")
    if output.exists():
        parser.error("Refusing to overwrite existing evidence")
    return refresh(ROOT, output)


if __name__ == "__main__":
    sys.exit(main())
