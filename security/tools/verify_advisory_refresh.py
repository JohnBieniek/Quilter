"""Offline semantic replay of the dated pre-remediation advisory capture.

An empty issue list preserves the known CPython finding; a separate verifier
must establish the selected backport. This module never calls a network API.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import pathlib
import re
import types

ROOT = pathlib.Path(__file__).resolve().parents[2]
REPORT = "security/evidence/advisory-refresh-2026-12-20.json"
HELPER = "security/tools/refresh_advisories.py"
MAX_AGE = dt.timedelta(days=7)
EXPECTED_SELECTED_MATCH = {
    "query": {"package": {"ecosystem": "GIT", "name": "https://github.com/python/cpython.git"}, "version": "v3.13.18"},
    "advisoryIds": ["CVE-2026-124249"],
}
HISTORICAL_INPUTS = {
    "backend/Dockerfile": {"bytes": 4869, "sha256": "679ddd7cfc0df826239f8d92c0bc3f536cd02160752af9952d010b301b4f87d1", "normalizedSha256": "679ddd7cfc0df826239f8d92c0bc3f536cd02160752af9952d010b301b4f87d1"},
    "security/evidence/reviewed-inputs.json": {"bytes": 11930, "sha256": "3418f1b5f26c1e586937685e6ef96630ffd5470216df8d57fb65770b19e4bc51", "normalizedSha256": "3418f1b5f26c1e586937685e6ef96630ffd5470216df8d57fb65770b19e4bc51"},
}


def _json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            _require(key not in result, "Duplicate JSON key: " + key)
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def _helper(root, reviewed, capture_hash):
    # Hash before loading, then compile these exact verified bytes. No pycache,
    # import search, or time-of-check/reopen path can substitute other code.
    path = pathlib.Path(root) / HELPER
    raw = path.read_bytes()
    actual = hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
    _require(actual == reviewed["files"].get(HELPER) == capture_hash, "Refresh helper hash differs before loading")
    module = types.ModuleType("advisory_refresh_replay_helper")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _timestamp(text):
    value = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    _require(value.utcoffset() == dt.timedelta(), "Timestamp is not UTC")
    return value


def _replay(root, now):
    raw = (root / REPORT).read_bytes()
    _require(len(raw) <= 16 * 1024 * 1024, "Advisory report exceeds bound")
    reviewed = _json((root / "security/evidence/reviewed-inputs.json").read_bytes())
    _require(reviewed["files"].get(REPORT) == hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest(), "Advisory capture is not bound to current reviewed snapshot")
    report = _json(raw)
    helper = _helper(root, reviewed, report["inputs"][HELPER]["normalizedSha256"])
    _require(report["schemaVersion"] == 1 and report["status"] == "advisories-detected" and report["errors"] == [], "Unexpected advisory capture status or errors")
    _require(report["gitCommit"] == "ac268e9c704dbcb1998cd340866030c9f8429e74", "Unexpected pre-remediation commit")
    _require(set(report["execution"]) == {"applicationExecuted", "buildExecuted", "imageExecuted", "packagesInstalled", "patchesApplied", "thirdPartyCodeExecuted"} and all(value is False for value in report["execution"].values()), "Advisory capture makes an execution claim")
    start, end = _timestamp(report["startedAt"]), _timestamp(report["completedAt"])
    _require(start <= end <= now + dt.timedelta(minutes=5), "Invalid advisory capture time window")
    _require(now - end <= MAX_AGE, "Advisory capture is older than seven days; refresh required")
    snapshots, expected, expected_controls, projected, runtimes, counts = helper.collect(root)
    _require(set(report["inputs"]) == set(snapshots), "Advisory input coverage differs")
    for name, snapshot in snapshots.items():
        captured = report["inputs"][name]
        if name in HISTORICAL_INPUTS:
            matches = captured == HISTORICAL_INPUTS[name]
        elif name.endswith("-security.json"):
            matches = captured["bytes"] == snapshot["bytes"] and captured["sha256"] == snapshot["sha256"]
        else:
            matches = captured["normalizedSha256"] == snapshot["normalizedSha256"]
        _require(matches, "Advisory input binding changed: " + name)
    _require(report["categoryIdentityCounts"] == counts and report["projectedInventory"] == projected, "Advisory inventory or category coverage differs")
    _require(len(expected) == 692 and len(expected_controls) == 6, "Reviewed advisory scope changed")
    groups = {"selected": expected, "positiveControls": expected_controls}
    states = {}
    for group, rows in groups.items():
        declared = report[group]
        _require(len(declared) == len(rows), "Missing or extra advisory identity")
        for index, row in enumerate(rows):
            _require(all(declared[index].get(k) == v for k, v in row.items()), "Declared advisory identity or provenance differs")
            states[(group, index)] = {"row": row, "ids": set(), "indexes": [], "token": None, "seenTokens": set()}

    def response(captured, url, payload, method):
        _require(captured["url"] == url and helper.allowed_url(url), "Unexpected advisory endpoint")
        _require(captured["method"] == method and captured["request"] == payload, "Advisory request differs from reconstructed query")
        _require(captured["ok"] is True and captured["httpStatus"] == 200, "Advisory request did not succeed")
        begun, finished = _timestamp(captured["requestedAt"]), _timestamp(captured["completedAt"])
        _require(start <= begun <= finished <= end, "Request outside capture time window")
        body = captured["responseRaw"].encode()
        _require(len(body) <= helper.MAX_BYTES and captured["responseBytes"] == len(body) and captured["responseSha256"] == helper.digest(body), "Advisory response hash or size mismatch")
        return helper.parse(body)

    npm_payload = {}
    for row in expected:
        q = row["query"]
        if q["package"]["ecosystem"] == "npm":
            npm_payload.setdefault(q["package"]["name"], []).append(q["version"])
    npm_payload = {name: sorted(set(versions)) for name, versions in sorted(npm_payload.items())}
    other = {}
    for request_index, captured in enumerate(report["requests"]):
        purpose = captured["purpose"]
        if purpose in ("osv", "osv-pagination"):
            refs = captured["queryReferences"]
            _require(isinstance(refs, list) and refs and len(refs) <= 100, "Invalid OSV batch references")
            queries = []
            for ref in refs:
                _require(isinstance(ref, list) and len(ref) == 2 and type(ref[1]) is int, "Invalid OSV reference")
                state = states[tuple(ref)]
                q = state["row"]["query"]
                if purpose == "osv":
                    _require(not state["indexes"], "Repeated initial OSV query")
                else:
                    _require(len(refs) == 1 and state["indexes"] and state["token"], "Unrequested OSV pagination")
                    _require(state["token"] not in state["seenTokens"], "Repeated OSV pagination token")
                    state["seenTokens"].add(state["token"])
                    q = q | {"page_token": state["token"]}
                queries.append(q)
            _require(len({tuple(ref) for ref in refs}) == len(refs), "Duplicate OSV batch identity")
            response(captured, helper.OSV, {"queries": queries}, "POST")
            for ref, result in zip(refs, helper.batch_results(captured, len(refs))):
                state = states[tuple(ref)]
                state["indexes"].append(request_index)
                state["ids"].update(item["id"] for item in result.get("vulns", []))
                state["token"] = result.get("next_page_token")
        else:
            _require(purpose in ("npm-selected", "npm-positive-control", "secdb-main", "secdb-community") and purpose not in other, "Duplicate or unknown advisory request purpose")
            _require(captured["queryReferences"] is None, "Unexpected non-OSV query references")
            if purpose.startswith("npm-"):
                payload = npm_payload if purpose == "npm-selected" else {"lodash": ["4.17.20"]}
                data = response(captured, helper.NPM, payload, "POST")
                _require(isinstance(data, dict) and set(data) <= set(payload), "npm returned unqueried packages")
                for entries in data.values():
                    _require(isinstance(entries, list) and all(isinstance(item, dict) and "id" in item and "vulnerable_versions" in item for item in entries), "Malformed npm advisory entries")
                expected_npm = {"requestIndex": request_index, "identityCount": sum(map(len, payload.values())), "queryComplete": True, "result": data}
                _require(report[purpose] == expected_npm, "Declared npm result differs from response")
                _require(not data if purpose == "npm-selected" else bool(data.get("lodash")), "Selected npm advisory or failed npm positive control")
                other[purpose] = expected_npm
            else:
                repo = purpose[6:]
                response(captured, "https://secdb.alpinelinux.org/v3.25/" + repo + ".json", None, "GET")
                baseline = helper.parse((root / ("security/evidence/alpine-v3.25-" + repo + "-security.json")).read_bytes())
                controls = [row for row in expected_controls if row["query"]["package"]["ecosystem"] == helper.ALPINE]
                other[purpose] = helper.check_secdb(captured, repo, projected, baseline, controls) | {"requestIndex": request_index}
                _require(not other[purpose]["findings"], "Projected Alpine secdb advisory detected")
    _require(set(other) == {"npm-selected", "npm-positive-control", "secdb-main", "secdb-community"}, "Missing advisory service coverage")
    _require(report["alpineSecdb"] == [other["secdb-main"], other["secdb-community"]], "Declared Alpine results differ from replay")
    all_ids, control_ids, matches = set(), set(), []
    for (group, index), state in states.items():
        declared, row = report[group][index], state["row"]
        _require(state["indexes"] and not state["token"], "Missing query or unfinished OSV pagination")
        _require(declared["queryComplete"] is True and declared["requestIndexes"] == state["indexes"] and declared["advisoryIds"] == sorted(state["ids"]), "Declared OSV result differs from response")
        all_ids.update(state["ids"])
        if group == "positiveControls":
            responsive = bool(state["ids"]) and set(row.get("expectedMinimumIds", [])) <= state["ids"]
            _require(responsive and declared["controlResponsive"] is True, "Positive advisory control failed")
            control_ids.update(state["ids"])
        elif state["ids"]:
            match = {"query": row["query"], "advisoryIds": sorted(state["ids"])}
            _require(match == EXPECTED_SELECTED_MATCH, "Unexpected selected-component advisory")
            matches.append(match | {"references": row["references"]})
    _require(len(matches) == 1, "Known CPython advisory was removed or duplicated")
    _require(set(report["osvAdvisoryRecords"]) == all_ids, "Full OSV advisory record coverage differs")
    for identifier, captured in report["osvAdvisoryRecords"].items():
        _require(re.fullmatch(r"[A-Za-z0-9._-]+", identifier), "Invalid advisory identifier")
        record = response(captured, "https://api.osv.dev/v1/vulns/" + identifier, None, "GET")
        _require(record.get("id") == identifier and not record.get("withdrawn"), "Changed or withdrawn OSV advisory")
        if identifier == "CVE-2026-124249":
            _require(any("v3.13.18" in item.get("versions", []) and any(span.get("type") == "GIT" and span.get("repo", "").removesuffix(".git") == "https://github.com/python/cpython" for span in item.get("ranges", [])) for item in record.get("affected", [])), "CPython affected-version evidence missing")
    _require(report["runtimes"] == [row | {"positiveControlResponsive": True} for row in runtimes], "Runtime coverage claim differs")
    summary = {"selectedIdentityCount": len(expected), "selectedQueriesCompleted": len(expected),
               "npmIdentityCount": sum(map(len, npm_payload.values())), "positiveControlCount": len(expected_controls),
               "projectedPackageEntryCount": len(projected), "virtualPackageEntryCount": sum(not row["origin"] for row in projected),
               "osvSelectedMatches": matches, "npmSelectedMatches": {}, "alpineSecdbSelectedMatches": [],
               "positiveControlAdvisoryIds": sorted(control_ids), "errorCount": 0,
               "scope": "Selected identities and projected OS packages only; controls are excluded from selected matches."}
    _require(report["summary"] == summary, "Advisory summary differs from replay")


def verify(root=ROOT, *, now=None):
    """Return issues; [] preserves the known finding and requires separate patch proof."""
    try:
        _replay(pathlib.Path(root), now or dt.datetime.now(dt.timezone.utc))
        return []
    except (ValueError, KeyError, TypeError, OSError, IndexError, AttributeError) as error:
        return ["advisory-refresh: " + str(error)]


if __name__ == "__main__":
    issues = verify()
    print("\n".join(issues) if issues else "Advisory capture replay passed; CPython CVE-2026-124249 remains recorded and requires separate remediation proof.")
    raise SystemExit(bool(issues))
