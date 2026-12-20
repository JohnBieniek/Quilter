"""Inert source/recipe mutations; never import or execute retained CPython code."""
from pathlib import Path
import runpy
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
M = runpy.run_path(str(ROOT / "security/tools/verify_python_backport.py"))
ORIGINAL = """class CookieJar:
    def _cookie_from_cookie_tuple(self, tup, request):
        if expires is Absent:
            expires = None
            discard = True
        elif expires <= self._now:
            try:
                self.clear(domain, path, name)
            except KeyError:
                pass
            _debug('expired')
            return None
        return Cookie(version, name, value)

    def unchanged(self):
        return 'same'
"""
FIXED = """class CookieJar:
    def _cookie_from_cookie_tuple(self, tup, request):
        if expires is Absent:
            expires = None
            discard = True
        cookie = Cookie(version, name, value)
        if expires is not None and expires <= self._now:
            if self._policy.set_ok(cookie, request):
                try:
                    self.clear(domain, path, name)
                except KeyError:
                    pass
                _debug('expired')
            return None
        return cookie

    def unchanged(self):
        return 'same'
"""
RECIPE = "\n".join([M["BASE"], "ARG SECURITY_REVIEW", M["GUARD"], M["ADD"], M["CLEANUP"],
                       "FROM os-patched AS dependencies", "FROM os-patched AS runtime"]) + "\n"


class BackportTests(unittest.TestCase):
    def test_exact_source_transformation(self):
        self.assertEqual(M["validate_source_delta"](ORIGINAL, FIXED), [])

    def test_unrelated_delta_rejected(self):
        self.assertTrue(M["validate_source_delta"](ORIGINAL, FIXED.replace("return 'same'", "return 'changed'")))

    def test_policy_or_clear_mutations_rejected(self):
        for changed in (FIXED.replace("self._policy.set_ok(cookie, request)", "True"),
                        FIXED.replace("self._policy.set_ok(cookie, request)", "not self._policy.set_ok(cookie, request)"),
                        FIXED.replace("self.clear(domain, path, name)", "self.clear()"),
                        FIXED.replace("return cookie", "self.clear(domain, path, name)\n        return cookie"),
                        ORIGINAL):
            with self.subTest(changed=changed):
                self.assertTrue(M["validate_source_delta"](ORIGINAL, changed))

    def test_exact_recipe_and_crlf(self):
        self.assertEqual(M["validate_recipe"](RECIPE), [])
        self.assertEqual(M["validate_recipe"](RECIPE.replace("\n", "\r\n")), [])

    def test_missing_or_partial_bytecode_cleanup_rejected(self):
        for changed in (RECIPE.replace(M["CLEANUP"], ""),
                        RECIPE.replace("cookiejar.*.pyc", "cookiejar.cpython-313.pyc"),
                        RECIPE.replace(" /usr/local/lib/python3.13/http/cookiejar.pyo", "")):
            with self.subTest(changed=changed):
                self.assertTrue(M["validate_recipe"](changed))

    def test_wrong_download_or_base_rejected(self):
        for changed in (RECIPE.replace(M["FIXED_SHA256"], "a" * 64),
                        RECIPE.replace("--chmod=444", "--chmod=600"),
                        RECIPE.replace("raw.githubusercontent.com", "example.invalid"),
                        RECIPE.replace("python:3.13.18-alpine3.25", "python:3.13.18-slim")):
            with self.subTest(changed=changed):
                self.assertTrue(M["validate_recipe"](changed))

    def test_wrong_order_or_stage_rejected(self):
        for changed in (RECIPE.replace(M["ADD"] + "\n" + M["CLEANUP"], M["CLEANUP"] + "\n" + M["ADD"]),
                        RECIPE.replace(M["GUARD"], ""),
                        RECIPE.replace(M["ADD"] + "\n" + M["CLEANUP"] + "\n", "").replace(
                            "FROM os-patched AS dependencies", "FROM os-patched AS dependencies\n" + M["ADD"] + "\n" + M["CLEANUP"]),
                        RECIPE + M["ADD"] + "\n"):
            with self.subTest(changed=changed):
                self.assertTrue(M["validate_recipe"](changed))

    def test_retained_exact_bytes_and_mutations(self):
        with tempfile.TemporaryDirectory(prefix="quilter-backport-test-") as directory:
            root = Path(directory)
            evidence = root / M["EVIDENCE"]
            evidence.mkdir(parents=True)
            (root / "backend").mkdir()
            (root / "backend/Dockerfile").write_bytes(RECIPE.encode())
            for name in M["INPUTS"]:
                (evidence / name).write_bytes((ROOT / M["EVIDENCE"] / name).read_bytes())
            self.assertEqual(M["verify"](root), [])
            original = evidence / "image-cookiejar.txt"
            raw = original.read_bytes()
            original.write_bytes(raw.replace(b"CookieJar", b"CookieJax", 1))
            self.assertTrue(M["verify"](root))
            original.write_bytes(raw)
            (evidence / "upstream-fix.patch").unlink()
            self.assertTrue(M["verify"](root))


if __name__ == "__main__":
    unittest.main()
