"""Restricted data-only npm v3 to pnpm v9 lock conversion; executes no packages.

This preserves this reviewed graph without resolution. Unsupported formats,
missing required edges, and multiple effective contexts for one identity fail.
It is not a general package manager or a substitute for independent verification.
"""
import base64
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import tarfile

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "security/evidence"
NAME = r"(?:@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_.-]+"
LOCATION = re.compile(r"node_modules/" + NAME + r"(?:/node_modules/" + NAME + r")*")
META_FIELDS = ("engines", "os", "cpu", "libc", "peerDependencies", "peerDependenciesMeta")
EDGE_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta")
WORKSPACE_SETTINGS = {"autoInstallPeers": False, "ignoreScripts": True, "ignorePnpmfile": True,
                      "shellEmulator": False, "nodeLinker": "isolated", "virtualStoreType": "project"}

def unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("Duplicate JSON key: " + key)
        value[key] = item
    return value

def read_json(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)

def parent_package(location):
    if "/node_modules/" in location:
        return location.rsplit("/node_modules/", 1)[0]
    return ""

def resolve_location(packages, location, dependency):
    if not re.fullmatch(NAME, dependency):
        raise ValueError("Unsupported dependency name: " + dependency)
    while True:
        candidate = (location + "/" if location else "") + "node_modules/" + dependency
        if candidate in packages:
            return candidate
        if not location:
            return None
        location = parent_package(location)

def identity(location, package):
    name = location.rsplit("node_modules/", 1)[-1]
    version = package.get("version", "")
    if not re.fullmatch(r"[1-9][0-9]*\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?|0\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", version):
        raise ValueError("Unsupported package version: " + str(version))
    if package.get("name", name) != name:
        raise ValueError("Package aliases are unsupported")
    return name, version

def convert(manifest, lock, manifests):
    if lock.get("lockfileVersion") != 3 or not isinstance(lock.get("packages"), dict):
        raise ValueError("Only npm lockfile v3 is supported")
    packages = lock["packages"]
    if "" not in packages:
        raise ValueError("Missing npm root package")
    for key in ("pnpm", "workspaces", "overrides", "bundledDependencies", "bundleDependencies", "devEngines"):
        if manifest.get(key):
            raise ValueError("Unsupported root configuration: " + key)
    for field in ("dependencies", "devDependencies", "optionalDependencies"):
        if manifest.get(field, {}) != packages[""].get(field, {}):
            raise ValueError("Root manifest and npm lock differ: " + field)
    converted = {"lockfileVersion": "9.0", "settings": {"autoInstallPeers": False, "excludeLinksFromLockfile": False},
                 "importers": {".": {}}, "packages": {}, "snapshots": {}}
    graph = {}
    absent_optional = []
    locations_by_id = {}
    for location, package in packages.items():
        if not location:
            continue
        if not LOCATION.fullmatch(location) or package.get("link") or package.get("inBundle"):
            raise ValueError("Unsupported npm package location: " + location)
        name, version = identity(location, package)
        key = name + "@" + version
        archive_manifest = manifests[key]
        if (archive_manifest.get("name"), archive_manifest.get("version")) != (name, version):
            raise ValueError("Archive identity mismatch: " + key)
        for field in EDGE_FIELDS:
            if archive_manifest.get(field, {}) != package.get(field, {}):
                raise ValueError("Archive and npm lock disagree on " + field + ": " + key)
        if archive_manifest.get("bundleDependencies") or archive_manifest.get("bundledDependencies") or archive_manifest.get("directories", {}).get("bin"):
            raise ValueError("Unsupported bundled or implicit-bin package: " + key)
        if any(archive_manifest.get("scripts", {}).get(hook) for hook in ("preinstall", "install", "postinstall")):
            raise ValueError("Installation hooks require separate review: " + key)
        integrity = package.get("integrity", "")
        if not re.fullmatch(r"sha512-[A-Za-z0-9+/]+={0,2}", integrity):
            raise ValueError("Expected strong pinned npm integrity")
        if not package.get("resolved", "").startswith("https://registry.npmjs.org/"):
            raise ValueError("Expected official registry artifact")
        metadata = {"resolution": {"integrity": integrity, "tarball": package["resolved"]}}
        for field in META_FIELDS:
            if field in archive_manifest:
                metadata[field] = archive_manifest[field]
        if archive_manifest.get("bin"):
            metadata["hasBin"] = True
        required = dict(package.get("dependencies", {}))
        optional = dict(package.get("optionalDependencies", {}))
        for dependency in optional:
            required.pop(dependency, None)
        for peer, specifier in package.get("peerDependencies", {}).items():
            if peer in required or peer in optional:
                continue
            target = optional if package.get("peerDependenciesMeta", {}).get(peer, {}).get("optional") is True else required
            target[peer] = specifier
        snapshot = {}
        resolved_graph = {}
        for field, dependencies in (("dependencies", required), ("optionalDependencies", optional)):
            values = {}
            for dependency in sorted(dependencies):
                target_location = resolve_location(packages, location, dependency)
                if target_location is None:
                    if field == "optionalDependencies":
                        absent_optional.append({"location": location, "dependency": dependency})
                        continue
                    raise ValueError("Missing required dependency: " + location + " -> " + dependency)
                target_name, target_version = identity(target_location, packages[target_location])
                if target_name != dependency:
                    raise ValueError("Unsupported aliased resolution")
                values[dependency] = target_version
                resolved_graph[dependency] = {"identity": target_name + "@" + target_version,
                    "kind": field, "peer": dependency in package.get("peerDependencies", {})}
            if values:
                snapshot[field] = values
        if package.get("optional") is True:
            snapshot["optional"] = True
        if key in converted["snapshots"] and (converted["snapshots"][key] != snapshot or converted["packages"][key] != metadata):
            raise ValueError("Identity has differing effective contexts: " + key)
        converted["packages"][key] = metadata
        converted["snapshots"][key] = snapshot
        graph[location] = resolved_graph
        locations_by_id.setdefault(key, []).append(location)
    direct = {}
    for field in ("dependencies", "devDependencies", "optionalDependencies"):
        values = {}
        for name, specifier in sorted(manifest.get(field, {}).items()):
            location = resolve_location(packages, "", name)
            if location is None:
                raise ValueError("Missing root dependency: " + name)
            target_name, version = identity(location, packages[location])
            values[name] = {"specifier": specifier, "version": version}
            direct[name] = target_name + "@" + version
        if values:
            converted["importers"]["."][field] = values
    reachable = set()
    pending = list(direct.values())
    while pending:
        key = pending.pop()
        if key in reachable:
            continue
        reachable.add(key)
        for field in ("dependencies", "optionalDependencies"):
            pending.extend(name + "@" + version for name, version in converted["snapshots"][key].get(field, {}).items())
    if reachable != set(converted["packages"]):
        raise ValueError("Converted lock contains unreachable artifacts")
    return converted, {"locationsByIdentity": locations_by_id, "edgesByLocation": graph,
                       "absentOptionalDependencies": absent_optional, "directDependencies": direct}

def reviewed_manifests(root, lock):
    manifests = {}
    evidence = {}
    cache = root / "security/quarantine/packages"
    for location, package in lock["packages"].items():
        if not location:
            continue
        name, version = identity(location, package)
        key = name + "@" + version
        if key in manifests:
            continue
        integrity = package["integrity"]
        filename = hashlib.sha256(("sri:" + integrity).encode()).hexdigest() + ".tgz"
        raw = (cache / filename).read_bytes()
        if "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode() != integrity:
            raise ValueError("Cached archive differs from lock: " + key)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            roots = [entry for entry in archive if entry.isfile() and len(PurePosixPath(entry.name).parts) == 2
                     and PurePosixPath(entry.name).name == "package.json"]
            if len(roots) != 1 or roots[0].size > 1024 * 1024:
                raise ValueError("Ambiguous root manifest: " + key)
            raw_manifest = archive.extractfile(roots[0]).read()
            manifests[key] = json.loads(raw_manifest, object_pairs_hook=unique)
        evidence[key] = {"archiveSha256": hashlib.sha256(raw).hexdigest(), "integrity": integrity,
            "manifestPath": roots[0].name, "manifestSha256": hashlib.sha256(raw_manifest).hexdigest(),
            "metadata": {field: manifests[key][field] for field in ("name", "version", "bin", "directories", "scripts", *EDGE_FIELDS, *META_FIELDS)
                         if field in manifests[key]}}
    return manifests, evidence

def main():
    manifest = read_json(ROOT / "frontend/package.json")
    lock = read_json(ROOT / "frontend/package-lock.json")
    workspace = ROOT / "frontend/pnpm-workspace.yaml"
    if read_json(workspace) != WORKSPACE_SETTINGS:
        raise ValueError("Unexpected pnpm workspace settings")
    manifests, metadata = reviewed_manifests(ROOT, lock)
    converted, evidence = convert(manifest, lock, manifests)
    output = ROOT / "frontend/pnpm-lock.yaml"
    output.write_bytes((json.dumps(converted, indent=2, sort_keys=True) + "\n").encode("utf8"))
    evidence.update({"method": "Restricted first-party standard-library data transformation; no package-manager or package code executed",
        "npmLockSha256": hashlib.sha256((ROOT / "frontend/package-lock.json").read_bytes()).hexdigest(),
        "manifestSha256": hashlib.sha256((ROOT / "frontend/package.json").read_bytes()).hexdigest(),
        "workspaceSha256": hashlib.sha256(workspace.read_bytes()).hexdigest(),
        "converterSha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "pnpmLockSha256": hashlib.sha256(output.read_bytes()).hexdigest(),
        "packageMetadata": metadata, "runtimeValidated": False})
    (OUT / "frontend-lock-conversion.json").write_bytes((json.dumps(evidence, indent=2, sort_keys=True) + "\n").encode("utf8"))
    print(json.dumps({"artifacts": len(converted["packages"]), "snapshots": len(converted["snapshots"]),
        "npmLocations": len(lock["packages"]) - 1, "directDependencies": len(evidence["directDependencies"]),
        "edges": sum(len(edges) for edges in evidence["edgesByLocation"].values()),
        "absentOptionalDependencies": len(evidence["absentOptionalDependencies"]), "runtimeValidated": False}))

if __name__ == "__main__":
    main()
