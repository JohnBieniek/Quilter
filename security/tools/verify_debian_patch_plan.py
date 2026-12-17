"""Static Debian replacement closure; never runs dpkg, scripts, or downloaded code.

Implements Debian Policy version ordering and binary relationship semantics for
one native amd64 installation. Unsupported relationship syntax fails closed.
This is a metadata proof, not a package transaction or runtime safety proof.
"""
from __future__ import annotations

from collections import Counter
import datetime as dt
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
POLICY = "https://www.debian.org/doc/debian-policy/ch-controlfields.html#version"
RELATIONSHIPS = "https://www.debian.org/doc/debian-policy/ch-relationships.html"
RELATION_FIELDS = ("Depends", "Pre-Depends", "Conflicts", "Breaks", "Provides", "Replaces")
NAME = r"[a-z0-9][a-z0-9+.-]+"
ATOM = re.compile(r"(" + NAME + r")(?::(amd64|native))?(?:\s*\((<<|<=|=|>=|>>)\s*([^\s()]+)\))?")
EXPECTED_TARGETS = {
    "node": {"libc-bin": "2.36-9+deb12u15", "libc6": "2.36-9+deb12u15", "libzstd1": "1.5.4+dfsg2-5+deb12u1"},
    "python": {"libc-bin": "2.41-12+deb13u6", "libc6": "2.41-12+deb13u6", "libzstd1": "1.5.7+dfsg-1+deb13u1",
               "libssl3t64": "3.5.10-1~deb13u1", "openssl": "3.5.10-1~deb13u1", "openssl-provider-legacy": "3.5.10-1~deb13u1"},
}


def read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key: " + key)
            result[key] = value
        return result
    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def split_version(value):
    if not isinstance(value, str) or not value or not value.isascii():
        raise ValueError("Unsupported Debian version: " + str(value))
    epoch, rest = 0, value
    if ":" in rest:
        prefix, rest = rest.split(":", 1)
        if not re.fullmatch(r"[0-9]+", prefix):
            raise ValueError("Invalid Debian epoch: " + value)
        epoch = int(prefix)
    upstream, revision = rest.rsplit("-", 1) if "-" in rest else (rest, "0")
    if not re.fullmatch(r"[0-9][A-Za-z0-9.+~-]*", upstream) or not re.fullmatch(r"[A-Za-z0-9.+~]+", revision):
        raise ValueError("Unsupported Debian version syntax: " + value)
    return epoch, upstream, revision


def compare_part(left, right):
    def order(character):
        if character == "~":
            return -1
        if not character or character.isdigit():
            return 0
        return ord(character) if character.isalpha() else ord(character) + 256
    a = b = 0
    while a < len(left) or b < len(right):
        while (a < len(left) and not left[a].isdigit()) or (b < len(right) and not right[b].isdigit()):
            first = order(left[a] if a < len(left) else "")
            second = order(right[b] if b < len(right) else "")
            if first != second:
                return 1 if first > second else -1
            a += a < len(left)
            b += b < len(right)
        start_a, start_b = a, b
        while a < len(left) and left[a].isdigit():
            a += 1
        while b < len(right) and right[b].isdigit():
            b += 1
        digits_a, digits_b = left[start_a:a].lstrip("0"), right[start_b:b].lstrip("0")
        if len(digits_a) != len(digits_b):
            return 1 if len(digits_a) > len(digits_b) else -1
        if digits_a != digits_b:
            return 1 if digits_a > digits_b else -1
    return 0


def compare_versions(left, right):
    a, b = split_version(left), split_version(right)
    if a[0] != b[0]:
        return 1 if a[0] > b[0] else -1
    return compare_part(a[1], b[1]) or compare_part(a[2], b[2])


def parse_stanzas(text):
    result, current, field = [], {}, None
    for line in text.splitlines() + [""]:
        if not line:
            if current:
                result.append(current)
                current, field = {}, None
        elif line[0] in " \t":
            if field is None:
                raise ValueError("Orphan Debian control continuation")
            current[field] += "\n" + line
        else:
            match = re.fullmatch(r"([A-Za-z][A-Za-z0-9-]*):[ \t]*(.*)", line)
            if not match or match[1].lower() in {key.lower() for key in current}:
                raise ValueError("Malformed or duplicated Debian control field")
            field = match[1]
            current[field] = match[2]
    return result


def relationships(value, field):
    if value is None:
        return []
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Empty or invalid " + field)
    groups = []
    for group in value.split(","):
        alternatives = group.split("|")
        if len(alternatives) > 1 and field not in ("Depends", "Pre-Depends"):
            raise ValueError("Alternatives are unsupported in " + field)
        parsed = []
        for alternative in alternatives:
            match = ATOM.fullmatch(alternative.strip())
            if not match:
                raise ValueError("Unsupported " + field + " relationship: " + alternative)
            name, architecture, operator, version = match.groups()
            if version is not None:
                split_version(version)
            if field == "Provides" and (architecture is not None or operator not in (None, "=")):
                raise ValueError("Unsupported versioned or qualified Provides")
            parsed.append((name, architecture, operator, version))
        groups.append(parsed)
    return groups


def package_map(records, installed=False):
    result = {}
    for record in records:
        name = record.get("Package")
        if not isinstance(name, str) or not re.fullmatch(NAME, name) or name in result:
            raise ValueError("Invalid or duplicate installed package identity")
        if record.get("Architecture") not in ("amd64", "all"):
            raise ValueError("Unsupported package architecture: " + name)
        if installed and record.get("Status") != "install ok installed":
            raise ValueError("Package is not fully configured: " + name)
        if record.get("Multi-Arch", "no") not in ("no", "same", "foreign", "allowed"):
            raise ValueError("Unsupported Multi-Arch declaration: " + name)
        split_version(record["Version"])
        for field in RELATION_FIELDS:
            relationships(record.get(field), field)
        result[name] = record
    if not result:
        raise ValueError("Empty installed package inventory")
    return result


def providers(packages):
    result = {}
    for name, package in packages.items():
        result.setdefault(name, []).append((name, package["Version"]))
        for group in relationships(package.get("Provides"), "Provides"):
            virtual, _, _, version = group[0]
            result.setdefault(virtual, []).append((name, version))
    return result


def matching(atom, available, exclude=None):
    name, _, operator, required = atom
    found = []
    for owner, version in available.get(name, []):
        if owner == exclude:
            continue
        if operator is None:
            found.append(owner)
        elif version is not None:
            order = compare_versions(version, required)
            if {"<<": order < 0, "<=": order <= 0, "=": order == 0, ">=": order >= 0, ">>": order > 0}[operator]:
                found.append(owner)
    return found


def check_state(packages, include_dependencies=True):
    errors, counts = [], {"dependencyGroups": 0, "negativeRelations": 0}
    available = providers(packages)
    for name, package in packages.items():
        if include_dependencies:
            for field in ("Depends", "Pre-Depends"):
                for group in relationships(package.get(field), field):
                    counts["dependencyGroups"] += 1
                    if not any(matching(atom, available) for atom in group):
                        errors.append(name + ": unsatisfied " + field + " " + repr(group))
        for field in ("Breaks", "Conflicts"):
            for group in relationships(package.get(field), field):
                counts["negativeRelations"] += 1
                other = matching(group[0], available, exclude=name)
                if other:
                    errors.append(name + ": " + field + " installed " + ", ".join(sorted(set(other))))
    return errors, counts


def verify_closure(installed, controls):
    """Check final closure and each unpack boundary, without claiming script safety."""
    base = package_map(installed, installed=True)
    replacements = package_map(controls)
    errors = []
    for name, package in replacements.items():
        if name not in base:
            errors.append("Plan adds an unreviewed package: " + name)
        elif package["Architecture"] != base[name]["Architecture"] or compare_versions(package["Version"], base[name]["Version"]) <= 0:
            errors.append("Plan must strictly upgrade the same installed architecture: " + name)
    baseline, _ = check_state(base)
    errors += ["Base: " + error for error in baseline]
    projected = dict(base)
    projected.update(replacements)
    final_errors, counts = check_state(projected)
    errors += ["Projected: " + error for error in final_errors]
    current = dict(base)
    transition_count = 0
    for package in controls:
        name = package["Package"]
        available = providers(current)
        previous = providers(base)
        for group in relationships(package.get("Pre-Depends"), "Pre-Depends"):
            # An already-unpacked provider must satisfy both its old configured
            # version and its current version; reject any unsupported ordering.
            valid = set()
            for atom in group:
                valid.update(set(matching(atom, available)) & set(matching(atom, previous)))
            if not valid:
                errors.append(name + ": Pre-Depends is not satisfied before unpack")
        current[name] = package
        transition_errors, _ = check_state(current, include_dependencies=False)
        errors += ["Unpack " + name + ": " + error for error in transition_errors]
        transition_count += 1
    counts.update(installedPackages=len(base), replacementPackages=len(replacements), unpackStates=transition_count)
    return errors, counts


def validate_script_reviews(root, images):
    """Bind separate human static reviews to all script, trigger and payload inputs."""
    errors = []
    def text_record(record, label):
        data = record["text"].encode("utf-8")
        if record.get("sha256") != sha256(data) or record.get("size") != len(data):
            errors.append("Script/trigger bytes differ from reviewed identity: " + label)
    try:
        old = read_json(root / "security/evidence/debian-maintainer-script-review.json")
        new = read_json(root / "security/evidence/debian-new-scripts-review.json")
        if old.get("schemaVersion") != 1 or old.get("status") != "static-review-pass" or old.get("findings") != []:
            errors.append("Old maintainer-script and trigger review is incomplete")
        if any(old.get(key) is not False for key in ("patchesApplied", "commandsExecuted", "buildExecuted", "imageExecuted", "runtimeValidated")):
            errors.append("Old-script review must preserve the no-execution boundary")
        if new.get("schema") != 1 or new.get("findings") != [] or new.get("execution") != {
                "buildExecuted": False, "containerStarted": False, "maintainerScriptExecuted": False,
                "packageInstalled": False, "runtimeValidated": False}:
            errors.append("New maintainer-script review is incomplete or grants execution")
        if set(old["images"]) != {"node", "python"} or set(new["baseInventories"]) != {"node", "python"}:
            raise ValueError("Both base script reviews are required")
        reviewed_new = {(p["suite"], p["name"]): p for p in new["packages"]}
        expected_new = {(suite, name) for image, suite in (("node", "bookworm"), ("python", "trixie")) for name in EXPECTED_TARGETS[image]}
        if set(reviewed_new) != expected_new or len(new["packages"]) != len(expected_new):
            raise ValueError("New-script package inventory is incomplete or duplicated")
        for image, suite in (("node", "bookworm"), ("python", "trixie")):
            proof = old["images"][image]
            if proof.get("findings") != [] or not proof.get("reviewedBehavior"):
                errors.append(image + ": old-script findings remain unresolved")
            inputs = {image + suffix for suffix in ("-amd64-manifest.json", "-amd64-config.json", "-amd64-dpkg-status.txt", "-amd64-verified-inventory.json")}
            if set(proof["inputs"]) != inputs:
                raise ValueError(image + ": script base input coverage changed")
            for filename, expected in proof["inputs"].items():
                data = (root / "security/evidence" / filename).read_bytes()
                if filename.endswith("-verified-inventory.json"):
                    data = data.replace(b"\r\n", b"\n")
                if sha256(data) != expected:
                    errors.append(image + ": script review input changed: " + filename)
            manifest = read_json(root / "security/evidence" / (image + "-amd64-manifest.json"))
            config = read_json(root / "security/evidence" / (image + "-amd64-config.json"))
            if images["images"][image]["manifestDigest"] != "sha256:" + proof["inputs"][image + "-amd64-manifest.json"]:
                errors.append(image + ": old scripts were reviewed against another base")
            actual_layers = [(p["digest"], p["size"], p["diffId"]) for p in proof["layers"]]
            expected_layers = [(p["digest"], p["size"], diff) for p, diff in zip(manifest["layers"], config["rootfs"]["diff_ids"])]
            if actual_layers != expected_layers or any(p.get("sha256Verified") is not True or p.get("diffIdVerified") is not True for p in proof["layers"]):
                errors.append(image + ": old-script layer verification is incomplete")
            installed = package_map(parse_stanzas((root / "security/evidence" / (image + "-amd64-dpkg-status.txt")).read_text(encoding="utf-8")), installed=True)
            if any("Triggers-Pending" in p or "Triggers-Awaited" in p for p in installed.values()):
                errors.append(image + ": preexisting pending triggers are unreviewed")
            controls = read_json(root / "security/evidence" / (suite + "-patch-controls.json"))["packages"]
            if set(proof["oldControlScripts"]) != set(EXPECTED_TARGETS[image]) or set(proof["payloads"]) != set(EXPECTED_TARGETS[image]):
                raise ValueError(image + ": old-script or payload package coverage changed")
            for patch in controls:
                name = patch["control"]["Package"]
                reviewed = reviewed_new[(suite, name)]
                if (reviewed["version"], reviewed["architecture"], reviewed["archiveSha256"], reviewed["archiveBytes"], reviewed["url"]) != (
                        patch["control"]["Version"], patch["control"]["Architecture"], patch["index"]["SHA256"], int(patch["index"]["Size"]), patch["url"]):
                    errors.append(image + ": new-script archive identity changed: " + name)
                script_names = {"preinst", "prerm", "postinst", "postrm", "config", "triggers"} & set(patch["controlMembers"])
                expected_members = {member: {"bytes": len(patch["controlMembers"][member].encode("utf-8")),
                                             "sha256": sha256(patch["controlMembers"][member].encode("utf-8"))} for member in script_names}
                if reviewed["reviewedMembers"] != expected_members:
                    errors.append(image + ": new-script member coverage or bytes changed: " + name)
                previous = proof["oldControlScripts"][name]
                if previous["installedVersion"] != installed[name]["Version"] or previous["targetVersion"] != patch["control"]["Version"]:
                    errors.append(image + ": old/new script version context changed: " + name)
                if set(previous["members"]) != {"preinst", "prerm", "postinst", "postrm", "triggers"} or previous["members"]["prerm"] is not None:
                    errors.append(image + ": unreviewed old upgrade-removal script: " + name)
                for member, record in previous["members"].items():
                    if record is not None:
                        text_record(record, image + "/" + name + "/" + member)
                        if record.get("identicalToReplacement") != (record["text"] == patch["controlMembers"].get(member)):
                            errors.append(image + ": old/new script comparison changed: " + name + "/" + member)
                payload = proof["payloads"][name]
                if payload["archiveSha256"] != patch["index"]["SHA256"] or payload["archiveSize"] != int(patch["index"]["Size"]) or len(payload["paths"]) != payload["memberCount"] or len(set(payload["paths"])) != len(payload["paths"]):
                    errors.append(image + ": payload inventory is incomplete: " + name)
            for category in ("allTriggerDeclarations", "registeredTriggerFiles", "environmentFiles"):
                for name, record in proof[category].items():
                    text_record(record, image + "/" + name)
            triggers = proof["registeredTriggerFiles"]
            if triggers["var/lib/dpkg/triggers/Unincorp"]["text"] != "" or triggers["var/lib/dpkg/triggers/ldconfig"]["text"] != "libc-bin\n" or "var/lib/dpkg/triggers/libc-upgrade" in triggers:
                errors.append(image + ": unreviewed explicit trigger receiver or pending activation")
            prefixes = [line.split()[0].lstrip("/") for line in triggers["var/lib/dpkg/triggers/File"]["text"].splitlines() if line.strip()]
            for name, payload in proof["payloads"].items():
                matches = [path for path in payload["paths"] if any(path == prefix or path.startswith(prefix + "/") for prefix in prefixes)]
                if matches or payload["fileTriggerMatches"] != []:
                    errors.append(image + ": payload activates an unreviewed file trigger: " + name)
            absent = {"/sbin/init", "/usr/sbin/init", "/sbin/telinit", "/usr/sbin/telinit", "/usr/bin/systemd", "/usr/bin/systemctl", "/run/systemd/system"}
            if set(proof["absentPaths"]) != absent or any(proof["commandMetadata"][path]["metadata"] is not None for path in absent):
                errors.append(image + ": init/service absence assumptions changed")
            for path in ("/bin/sh", "/usr/bin/perl", "/usr/bin/dpkg", "/usr/bin/dpkg-query", "/usr/bin/dpkg-divert", "/usr/bin/dpkg-trigger", "/sbin/ldconfig"):
                if proof["commandMetadata"][path]["metadata"] is None:
                    errors.append(image + ": required script utility is absent: " + path)
            base_review = new["baseInventories"][image]
            inventory = (root / "security/evidence" / (image + "-amd64-verified-inventory.json")).read_bytes().replace(b"\r\n", b"\n")
            if base_review["sha256"] != sha256(inventory) or base_review["glibcVersion"] != installed["libc6"]["Version"] or any(name in installed for name in base_review["absentServicePackages"]):
                errors.append(image + ": new-script base assumptions changed")
        recipe = new["recipeFeasibility"]["inputs"]
        if set(recipe) != {"backend/Dockerfile", "frontend/Dockerfile", "frontend/pnpm-workspace.yaml"}:
            errors.append("Script review recipe input coverage changed")
        for rel, record in recipe.items():
            if record["sha256"] != sha256((root / rel).read_bytes().replace(b"\r\n", b"\n")):
                errors.append("Script review recipe input changed: " + rel)
    except (OSError, KeyError, ValueError, TypeError, AttributeError) as exc:
        errors.append("Maintainer-script review could not be established: " + str(exc))
    return errors


def validate_patch_authentication(root, images):
    """Bind recorded trusted-host signature verification to retained signed data."""
    errors = []
    try:
        proof = read_json(root / "security/evidence/debian-signature-reverification.json")
        if proof.get("schemaVersion") != 1 or proof.get("status") != "pass" or any(proof.get(key) is not False for key in ("imageExecuted", "buildExecuted", "packageInstalled")):
            errors.append("Debian signature review is incomplete")
        if set(proof["suites"]) != {"bookworm", "trixie"}:
            raise ValueError("Both Debian suite signatures are required")
        for image, suite in (("node", "bookworm"), ("python", "trixie")):
            record = proof["suites"][suite]
            index = read_json(root / "security/evidence" / (suite + "-security-snapshot-packages.json"))
            manifest = read_json(root / "security/evidence" / (image + "-amd64-manifest.json"))
            raw = (root / "security/evidence" / (suite + "-security-InRelease")).read_bytes()
            if (record["image"] != image or record["inReleaseFile"] != suite + "-security-InRelease"
                    or record["inReleaseSha256"] != sha256(raw) or record["inReleaseSha256"] != index["inReleaseSha256"]
                    or record["packagesSha256"] != index["packagesSha256"] or record["keyringSha256"] != index["keyringSha256"]
                    or record["baseLayerDigest"] not in {p["digest"] for p in manifest["layers"]}):
                errors.append(suite + ": signature proof input identity changed")
            if type(record["gpgvExitCode"]) is not int or record["gpgvExitCode"] != 0 or "[GNUPG:] VALIDSIG " not in record["gpgvStatus"] or any(word in record["gpgvStatus"] for word in ("BADSIG", "ERRSIG", "NO_PUBKEY", "REVKEYSIG", "EXPKEYSIG")):
                errors.append(suite + ": trusted-host signature verification did not pass")
            text = raw.decode("utf-8").replace("\r\n", "\n")
            section = re.search(r"(?m)^SHA256:\n((?: [a-f0-9]{64}\s+[0-9]+\s+[^\n]+\n)+)", text)
            entries = {} if section is None else {path: (checksum, int(size)) for checksum, size, path in re.findall(r"([a-f0-9]{64})\s+([0-9]+)\s+(\S+)", section[1])}
            if record["signedIndexPath"] != "main/binary-amd64/Packages.xz" or entries.get(record["signedIndexPath"]) != (record["packagesSha256"], record["packagesBytes"]):
                errors.append(suite + ": index hash/size is absent from retained signed SHA256 section")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        errors.append("Debian signature evidence could not be established: " + str(exc))
    return errors


def verify(root=ROOT):
    report = {"schema": 1, "observedAt": dt.datetime.now(dt.timezone.utc).isoformat(), "status": "blocked",
              "errors": [], "images": {}, "inputs": {}, "patchesApplied": False, "runtimeValidated": False,
              "buildApproved": False, "sources": [POLICY, RELATIONSHIPS],
              "scope": "Projected dependency and reverse-conflict closure plus unpack metadata constraints only; maintainer scripts, triggers, archive authentication and runtime behavior require separate evidence"}
    for image, suite in (("node", "bookworm"), ("python", "trixie")):
        try:
            paths = {"status": "security/evidence/" + image + "-amd64-dpkg-status.txt",
                     "inventory": "security/evidence/" + image + "-amd64-verified-inventory.json",
                     "controls": "security/evidence/" + suite + "-patch-controls.json",
                     "index": "security/evidence/" + suite + "-security-snapshot-packages.json"}
            for key, rel in paths.items():
                data = (root / rel).read_bytes()
                report["inputs"][rel] = {"sha256": sha256(data if key == "status" else data.replace(b"\r\n", b"\n"))}
            installed = parse_stanzas((root / paths["status"]).read_text(encoding="utf-8"))
            inventory, plan, index = (read_json(root / paths[key]) for key in ("inventory", "controls", "index"))
            wanted = Counter((p["Package"], p["Version"], p["Architecture"], p.get("Source")) for p in installed)
            actual = Counter((p["Package"], p["Version"], p["Architecture"], p.get("Source")) for p in inventory["installedDebianPackages"])
            if actual != wanted:
                raise ValueError("Installed status differs from layer-verified inventory")
            if plan.get("suite") != suite or plan.get("indexSha256") != index.get("packagesSha256"):
                raise ValueError("Patch control index provenance changed")
            if index.get("signatureVerified") is not True or index.get("packagesHashVerified") is not True:
                raise ValueError("Patch index authentication evidence is incomplete")
            indexed = {p["Package"]: p for p in index["packages"]}
            controls = []
            for patch in plan["packages"]:
                control, full_index = patch["control"], patch["index"]
                name = control["Package"]
                for field, value in indexed[name].items():
                    if full_index.get(field) != value:
                        raise ValueError("Patch differs from authenticated index: " + name + " " + field)
                for field in ("Package", "Version", "Architecture", "Source", "Essential", "Multi-Arch") + RELATION_FIELDS:
                    if control.get(field) != full_index.get(field):
                        raise ValueError("Control/index relationship mismatch: " + name + " " + field)
                if patch["url"] != "https://snapshot.debian.org/archive/debian-security/20261216T000000Z/" + full_index["Filename"]:
                    raise ValueError("Unreviewed patch archive URL: " + name)
                if not re.fullmatch(r"[a-f0-9]{64}", full_index["SHA256"]) or int(full_index["Size"]) <= 0:
                    raise ValueError("Missing patch archive identity: " + name)
                if not isinstance(patch.get("controlMembers"), dict):
                    raise ValueError("Missing package maintainer-script inventory: " + name)
                controls.append(control)
            if {p["Package"]: p["Version"] for p in controls} != EXPECTED_TARGETS[image]:
                raise ValueError("Patch target set differs from the complete reviewed remediation plan")
            errors, counts = verify_closure(installed, controls)
            report["images"][image] = {"status": "blocked" if errors else "pass", "counts": counts,
                "replacementOrder": [p["Package"] for p in controls],
                "plannedVersions": {p["Package"]: p["Version"] for p in controls}, "errors": errors}
            report["errors"] += [image + ": " + error for error in errors]
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            report["errors"].append(image + ": " + str(exc))
    report["status"] = "blocked" if report["errors"] else "pass"
    return report


if __name__ == "__main__":
    report = verify()
    (ROOT / "security/evidence/debian-patch-plan-verification.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    raise SystemExit(bool(report["errors"]))
