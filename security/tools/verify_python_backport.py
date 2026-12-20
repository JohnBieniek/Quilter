"""Read-only verification of one unapplied CPython source backport.

Retained Python files are hashed and parsed as syntax, never imported or run.
This checks the source plan, not a built image or runtime behavior.
"""
from __future__ import annotations

import ast
import copy
import hashlib
from pathlib import Path
import stat


EVIDENCE = "security/evidence/cpython-cookiejar"
ORIGINAL_SHA256 = "58208270abdb823f4337d4fdb8d8fbc8c8b009dc51ee6dd55cf4956912ee32ce"
FIXED_SHA256 = "d88db01f53951c92be73570dc4005907349ec5da4a34f4beeaf808ed87dc5909"
INPUTS = {
    "image-cookiejar.txt": (78176, ORIGINAL_SHA256),
    "upstream-tag-cookiejar.txt": (78176, ORIGINAL_SHA256),
    "upstream-fixed-cookiejar.txt": (78376, FIXED_SHA256),
    "upstream-fix.patch": (7100, "3f87d7b008f43984b4b1c1732095080e39fe240174631de6a6a7355c21058c4e"),
}
BASE = "FROM python:3.13.18-alpine3.25@sha256:8f4d8ec8d5b2dfa4e337d6d8daf296a1f71203635ba2a1986873e3f617ec8391 AS os-patched"
ADD = ("ADD --checksum=sha256:" + FIXED_SHA256 + " --chmod=444 "
       "https://raw.githubusercontent.com/python/cpython/56d893d8d44b75f2bd70d41d4a943346247d4603/Lib/http/cookiejar.py "
       "/usr/local/lib/python3.13/http/cookiejar.py")
CLEANUP = ("RUN --network=none rm -f "
           "/usr/local/lib/python3.13/http/__pycache__/cookiejar.*.pyc "
           "/usr/local/lib/python3.13/http/cookiejar.pyc "
           "/usr/local/lib/python3.13/http/cookiejar.pyo")
GUARD = 'RUN test "$SECURITY_REVIEW" = "review-cleared"'


def syntax(node):
    return ast.dump(node, include_attributes=False)


def expression(source):
    return ast.parse(source, mode="eval").body


def target(tree):
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "CookieJar"]
    if len(classes) != 1:
        raise ValueError("Expected exactly one CookieJar class")
    methods = [node for node in classes[0].body if isinstance(node, ast.FunctionDef)
               and node.name == "_cookie_from_cookie_tuple"]
    if len(methods) != 1:
        raise ValueError("Expected exactly one cookie construction method")
    return classes[0], methods[0]


def expected_method(original):
    """Construct the upstream transformation as AST data, without executing it."""
    result = copy.deepcopy(original)
    expiry, returned = result.body[-2:]
    if (not isinstance(expiry, ast.If) or syntax(expiry.test) != syntax(expression("expires is Absent"))
            or len(expiry.orelse) != 1 or not isinstance(expiry.orelse[0], ast.If)
            or not isinstance(returned, ast.Return) or not isinstance(returned.value, ast.Call)
            or syntax(returned.value.func) != syntax(expression("Cookie"))):
        raise ValueError("Original cookie construction shape changed")
    expired = expiry.orelse[0]
    if (syntax(expired.test) != syntax(expression("expires <= self._now")) or expired.orelse
            or not expired.body or syntax(expired.body[-1]) != syntax(ast.parse("return None").body[0])):
        raise ValueError("Original cookie expiry shape changed")
    expiry.orelse = []
    result.body[-2:] = [
        expiry,
        ast.Assign(targets=[ast.Name(id="cookie", ctx=ast.Store())], value=returned.value),
        ast.If(test=expression("expires is not None and expires <= self._now"), body=[
            ast.If(test=expression("self._policy.set_ok(cookie, request)"), body=expired.body[:-1], orelse=[]),
            expired.body[-1],
        ], orelse=[]),
        ast.Return(value=ast.Name(id="cookie", ctx=ast.Load())),
    ]
    return result


def validate_source_delta(original, fixed):
    errors = []
    try:
        before, after = ast.parse(original), ast.parse(fixed)
        before_class, before_method = target(before)
        after_class, after_method = target(after)
        expected = expected_method(before_method)
        if syntax(after_method) != syntax(expected):
            errors.append("Cookie method differs from the exact policy-before-expiry backport")
        clear_calls = [node for node in ast.walk(after_method) if isinstance(node, ast.Call)
                       and syntax(node.func) == syntax(expression("self.clear"))]
        if len(clear_calls) != 1 or syntax(clear_calls[0]) != syntax(expression("self.clear(domain, path, name)")):
            errors.append("Cookie expiry must contain exactly the reviewed clear call")
        before_class.body[before_class.body.index(before_method)] = ast.Pass()
        after_class.body[after_class.body.index(after_method)] = ast.Pass()
        if syntax(before) != syntax(after):
            errors.append("Unrelated Python source changed outside the cookie method")
    except (SyntaxError, ValueError, TypeError, IndexError) as error:
        errors.append("Cookie backport syntax could not be verified: " + str(error))
    return errors


def validate_recipe(source):
    lines = [" ".join(line.split()) for line in source.replace("\\\n", " ").splitlines()
             if line.strip() and not line.lstrip().startswith("#")]
    stages = [line for line in lines if line.startswith("FROM ")]
    if stages != [BASE, "FROM os-patched AS dependencies", "FROM os-patched AS runtime"]:
        return ["Python backport requires the exact reviewed base and shared stage inheritance"]
    base_stage = lines[:lines.index("FROM os-patched AS dependencies")]
    errors = []
    if [line for line in lines if "cookiejar" in line] != [ADD, CLEANUP]:
        errors.append("Python backport download or complete bytecode cleanup differs from the reviewed recipe")
    if ADD not in base_stage or CLEANUP not in base_stage:
        errors.append("Python backport and cleanup must both precede the dependency stage")
    elif base_stage.index(CLEANUP) != base_stage.index(ADD) + 1:
        errors.append("Python bytecode cleanup must immediately follow the pinned source replacement")
    if ("ARG SECURITY_REVIEW" not in base_stage or GUARD not in base_stage or ADD not in base_stage
            or not base_stage.index("ARG SECURITY_REVIEW") < base_stage.index(GUARD) < base_stage.index(ADD)):
        errors.append("Python source replacement must follow the build prohibition guard")
    return errors


def read_regular(root, relative, limit):
    path = root / relative
    for part in (path, *path.parents):
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
            raise ValueError("Link or reparse point in backport input: " + relative)
        if part == root:
            break
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError("Backport input is not a bounded regular file: " + relative)
    with path.open("rb") as handle:
        raw = handle.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Backport input exceeds its byte bound: " + relative)
    return raw


def verify(root):
    """Return static-plan errors; never write files, import retained code, or run it."""
    root = Path(root).absolute()
    errors, inputs = [], {}
    for name, (size, checksum) in INPUTS.items():
        try:
            raw = read_regular(root, EVIDENCE + "/" + name, size)
            if len(raw) != size or hashlib.sha256(raw).hexdigest() != checksum:
                errors.append("Retained CPython backport bytes changed: " + name)
            else:
                inputs[name] = raw
        except (OSError, ValueError) as error:
            errors.append(str(error))
    if len(inputs) == len(INPUTS):
        if inputs["image-cookiejar.txt"] != inputs["upstream-tag-cookiejar.txt"]:
            errors.append("Image cookiejar source differs from the exact upstream release file")
        errors += validate_source_delta(inputs["image-cookiejar.txt"], inputs["upstream-fixed-cookiejar.txt"])
    try:
        recipe = read_regular(root, "backend/Dockerfile", 64 * 1024).decode("utf-8-sig")
        errors += validate_recipe(recipe.replace("\r\n", "\n"))
    except (OSError, ValueError) as error:
        errors.append("Python backport recipe could not be read: " + str(error))
    return errors
