"""Independently compare a restricted pnpm graph with the preserved npm lock.

Only stdlib JSON is read. No resolver, package manager, install or build runs.
The pnpm file intentionally uses the JSON subset of YAML.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate key: " + key)
            result[key] = value
        return result
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def normalized_hash(path):
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def compare(manifest, npm, pnpm):
    errors = []
    if npm.get("lockfileVersion") != 3:
        return ["Unsupported npm lock schema"], {}
    if pnpm.get("lockfileVersion") != "9.0":
        errors.append("Unsupported pnpm lock schema")
    if set(pnpm) - {"lockfileVersion", "settings", "importers", "packages", "snapshots"}:
        errors.append("Unexpected pnpm top-level settings")
    if pnpm.get("settings") != {"autoInstallPeers": False, "excludeLinksFromLockfile": False}:
        errors.append("Unexpected pnpm resolution settings")
    locations = npm["packages"]
    artifacts = {}
    by_location = {}
    for location, item in locations.items():
        if not location:
            continue
        if item.get("link") or "node_modules/" not in location:
            raise ValueError("Unsupported npm location: " + location)
        name = location.rsplit("node_modules/", 1)[1]
        key = name + "@" + item["version"]
        by_location[location] = key
        identity = (item.get("resolved"), item.get("integrity"))
        if key in artifacts and artifacts[key][0] != identity:
            errors.append("Conflicting npm identity: " + key)
        if key in artifacts:
            prior = artifacts[key][1]
            for field in ("engines", "os", "cpu", "libc", "peerDependencies", "peerDependenciesMeta", "bin"):
                if prior.get(field) != item.get(field):
                    errors.append("Conflicting duplicate npm metadata: " + key + " " + field)
        artifacts[key] = (identity, item)

    def resolve(owner, name):
        # Node resolution walks physical directory ancestors, skipping a
        # node_modules/node_modules candidate. This differs from pnpm layout.
        parts = owner.split("/") if owner else []
        while True:
            if not parts or parts[-1] != "node_modules":
                candidate = "/".join(parts + ["node_modules", name])
                if candidate in by_location:
                    return candidate
            if not parts:
                return None
            parts.pop()

    expected_snapshots = {}
    absent_optional = 0
    edge_count = 0
    for location, key in by_location.items():
        item = locations[location]
        groups = {"dependencies": {}, "optionalDependencies": {}}
        optional = item.get("optionalDependencies", {})
        declarations = dict(item.get("dependencies", {}))
        declarations.update(optional)
        for name in item.get("peerDependencies", {}):
            declarations.setdefault(name, None)
        for name in declarations:
            target = resolve(location, name)
            optional_peer = (name in item.get("peerDependencies", {}) and
                             item.get("peerDependenciesMeta", {}).get(name, {}).get("optional") is True)
            optional_only_peer = optional_peer and name not in item.get("dependencies", {})
            if target is None:
                if name in optional or optional_only_peer:
                    absent_optional += 1
                    continue
                errors.append("Missing required npm edge: " + location + " -> " + name)
                continue
            group = "optionalDependencies" if name in optional or optional_only_peer else "dependencies"
            groups[group][name] = locations[target]["version"]
            edge_count += 1
        expected = {group: values for group, values in groups.items() if values}
        if item.get("optional") is True:
            expected["optional"] = True
        if key in expected_snapshots and expected_snapshots[key] != expected:
            errors.append("Multiple effective peer/dependency contexts: " + key)
        expected_snapshots[key] = expected

    packages, snapshots = pnpm.get("packages", {}), pnpm.get("snapshots", {})
    if set(packages) != set(artifacts):
        errors.append("Artifact identity set changed")
    if set(snapshots) != set(artifacts):
        errors.append("Snapshot identity set changed")
    for key, (identity, item) in artifacts.items():
        package = packages.get(key, {})
        if package.get("resolution") != {"integrity": identity[1], "tarball": identity[0]}:
            errors.append("Artifact URL/integrity changed: " + key)
        for field in ("engines", "os", "cpu", "libc", "peerDependencies", "peerDependenciesMeta"):
            default = {} if field in ("peerDependencies", "peerDependenciesMeta") else None
            if package.get(field, default) != item.get(field, default):
                errors.append("Package metadata changed: " + key + " " + field)
        if package.get("hasBin", False) != bool(item.get("bin")):
            errors.append("Binary-link metadata changed: " + key)
        if set(package) - {"resolution", "engines", "os", "cpu", "libc", "peerDependencies", "peerDependenciesMeta", "hasBin"}:
            errors.append("Unexpected package metadata: " + key)
        if snapshots.get(key) != expected_snapshots[key]:
            errors.append("Dependency/optional/peer edges changed: " + key)
    expected_importer = {}
    direct_count = 0
    for group in ("dependencies", "devDependencies", "optionalDependencies"):
        entries = {}
        if locations[""].get(group, {}) != manifest.get(group, {}):
            errors.append("Manifest and npm importer differ: " + group)
        for name, specifier in manifest.get(group, {}).items():
            location = resolve("", name)
            if location is None:
                errors.append("Missing direct package: " + name)
                continue
            entries[name] = {"specifier": specifier, "version": locations[location]["version"]}
            direct_count += 1
        if entries:
            expected_importer[group] = entries
    if pnpm.get("importers") != {".": expected_importer}:
        errors.append("Direct dependency/importer declarations changed")
    return errors, {"npmLocations": len(by_location), "artifacts": len(artifacts),
                    "directDependencies": direct_count, "resolvedEdges": edge_count,
                    "absentOptionalEdges": absent_optional}


def verify(root=ROOT):
    inputs = ("frontend/package.json", "frontend/package-lock.json", "frontend/pnpm-lock.yaml")
    errors, counts = compare(*(read_json(root / path) for path in inputs))
    return {"schema": 1, "observedAt": dt.datetime.now(dt.timezone.utc).isoformat(),
            "status": "fail" if errors else "pass", "errors": errors, "counts": counts,
            "inputs": {path: {"normalized_sha256": normalized_hash(root / path)} for path in inputs},
            "method": "Independent static comparison of all artifacts, importer specs, platform metadata and resolved dependency/optional/peer edges; no package execution",
            "installationValidated": False, "buildApproved": False}


if __name__ == "__main__":
    report = verify()
    (ROOT / "security/evidence/frontend-lock-verification.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    raise SystemExit(bool(report["errors"]))
