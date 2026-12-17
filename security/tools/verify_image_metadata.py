"""Verify retained registry metadata without network access or image execution.

This verifies metadata byte integrity and consistency with recorded inventories.
It does not re-download layers, prove the recorded layer inspection, or approve
an image for building or running.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import stat
import sys

IMAGE_REPOSITORIES = {
    "node": "library/node",
    "python": "library/python",
}
MAX_METADATA_BYTES = 4 * 1024 * 1024
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key: " + key)
        result[key] = value
    return result


def _read(root, name):
    path = root / "security" / "evidence" / name
    for part in (path, *path.parents):
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Metadata path contains a link/reparse point: " + name)
        if part == root:
            break
    if not path.is_file() or path.stat().st_size > MAX_METADATA_BYTES:
        raise ValueError("Metadata is not a bounded regular file: " + name)
    raw = path.read_bytes()
    value = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(value, dict):
        raise ValueError("Metadata must be a JSON object: " + name)
    return raw, value


def _check_bytes(raw, descriptor, label, errors):
    digest = descriptor.get("digest")
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        errors.append(label + ": invalid SHA-256 descriptor")
    elif "sha256:" + hashlib.sha256(raw).hexdigest() != digest:
        errors.append(label + ": exact-byte SHA-256 mismatch")
    if "size" in descriptor and (type(descriptor["size"]) is not int or descriptor["size"] != len(raw)):
        errors.append(label + ": descriptor size mismatch")


def validate_image_metadata(root, report):
    """Return errors for the two pinned image metadata chains; perform no writes."""
    root = Path(root).resolve()
    errors = []
    images = report.get("images") if isinstance(report, dict) else None
    if not isinstance(images, dict) or set(images) != set(IMAGE_REPOSITORIES):
        return ["Image metadata: expected exactly node and python records"]
    for name, repository in IMAGE_REPOSITORIES.items():
        label = "Image metadata " + name
        try:
            reviewed = images[name]
            if not isinstance(reviewed, dict):
                raise ValueError("reviewed record must be an object")
            index_raw, index = _read(root, name + "-index.json")
            manifest_raw, manifest = _read(root, name + "-amd64-manifest.json")
            config_raw, config = _read(root, name + "-amd64-config.json")
            _, inventory = _read(root, name + "-amd64-verified-inventory.json")
            _check_bytes(index_raw, {"digest": reviewed.get("indexDigest")}, label + " index", errors)
            if index.get("schemaVersion") != 2 or manifest.get("schemaVersion") != 2:
                errors.append(label + ": unsupported manifest/index schema")
            if reviewed.get("platform") != "linux/amd64":
                errors.append(label + ": reviewed platform mismatch")
            descriptors = [entry for entry in index["manifests"]
                           if entry.get("digest") == reviewed.get("manifestDigest")
                           and entry.get("platform", {}).get("architecture") == "amd64"
                           and entry.get("platform", {}).get("os") == "linux"]
            if len(descriptors) != 1:
                errors.append(label + ": index must select exactly one reviewed Linux/amd64 manifest")
            else:
                descriptor = descriptors[0]
                if "size" not in descriptor:
                    errors.append(label + ": index manifest descriptor size is missing")
                _check_bytes(manifest_raw, descriptor, label + " manifest", errors)
            _check_bytes(manifest_raw, {"digest": reviewed.get("manifestDigest")}, label + " reviewed manifest", errors)
            if "size" not in manifest["config"]:
                errors.append(label + ": config descriptor size is missing")
            _check_bytes(config_raw, manifest["config"], label + " config", errors)
            if (config.get("os"), config.get("architecture")) != ("linux", "amd64"):
                errors.append(label + ": config platform mismatch")
            if config.get("config", {}).get("OnBuild") not in (None, []):
                errors.append(label + ": unexpected inherited ONBUILD instructions")
            if inventory.get("image") != repository + "@" + str(reviewed.get("manifestDigest")):
                errors.append(label + ": inventory image identity mismatch")
            layers = manifest["layers"]
            recorded = inventory["layers"]
            if not layers or [(layer["digest"], layer["size"]) for layer in layers] != [
                    (layer["digest"], layer["size"]) for layer in recorded]:
                errors.append(label + ": manifest layer descriptors differ from recorded inventory")
            if any(layer.get("sha256Verified") is not True for layer in recorded):
                errors.append(label + ": recorded layer verification is incomplete")
            if any(not DIGEST.fullmatch(layer["digest"]) or type(layer["size"]) is not int
                   or layer["size"] < 1 for layer in layers):
                errors.append(label + ": invalid layer descriptor")
            diff_ids = config.get("rootfs", {}).get("diff_ids", [])
            if len(diff_ids) != len(layers) or any(not DIGEST.fullmatch(value) for value in diff_ids):
                errors.append(label + ": config layer identities/count are invalid")
            if name in ("node", "python") and (
                    [layer.get("diffId") for layer in recorded] != diff_ids
                    or any(layer.get("diffIdVerified") is not True for layer in recorded)):
                errors.append(label + ": uncompressed layer verification differs from the config")
            env = config.get("config", {}).get("Env", [])
            if name in ("node", "python"):
                key = "NODE_VERSION=" if name == "node" else "PYTHON_VERSION="
                if [entry[len(key):] for entry in env if entry.startswith(key)] != [reviewed.get("version")]:
                    errors.append(label + ": config version differs from reviewed version")
            elif config.get("config", {}).get("Labels", {}).get("org.opencontainers.image.version") != reviewed.get("version"):
                errors.append(label + ": config version label differs from reviewed version")
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            errors.append(label + ": " + str(exc))
    return errors


def main():
    root = Path(__file__).resolve().parents[2]
    try:
        _, report = _read(root, "reviewed-images.json")
        errors = validate_image_metadata(root, report)
    except (OSError, ValueError) as exc:
        errors = ["Image metadata: " + str(exc)]
    print(json.dumps({"status": "pass" if not errors else "blocked", "errors": errors,
                      "buildExecuted": False, "imageExecuted": False,
                      "scope": "Exact retained index/manifest/config bytes and recorded inventory consistency only"}, indent=2))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
