"""Deferred integration tests. Run only after the prebuild security gate clears."""
import io
import unittest

from werkzeug.datastructures import MultiDict
from server import MAX_UPLOAD_BYTES, create_app


class UploadTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()
        self.headers = {
            "X-Quilter-Upload": "1",
            "Sec-Fetch-Site": "same-origin",
            "Origin": "http://localhost:5173",
        }

    def upload(self, raw=b'{"message":"sample"}', *, headers=None, **kwargs):
        return self.client.post(
            "/api/upload",
            base_url="http://localhost:5173",
            headers=self.headers if headers is None else headers,
            data={"file": (io.BytesIO(raw), "sample.json")},
            **kwargs,
        )

    def test_valid_json_preserves_text(self):
        raw = b'{ "value": 12345678901234567890, "html": "<script>sample</script>" }'
        response = self.upload(raw)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json, {"text": raw.decode()})

    def test_utf8_bom_is_accepted(self):
        self.assertEqual(self.upload(b"\xef\xbb\xbf{} ").json, {"text": "{} "})

    def test_invalid_json_and_encoding_are_rejected(self):
        for raw in (b"", b"not JSON", b"{", b"\xff", b"NaN", b"Infinity", b"[" * 2000):
            with self.subTest(raw=raw[:20]):
                self.assertEqual(self.upload(raw).status_code, 400)

    def test_size_boundary(self):
        raw = b'"' + b"x" * (MAX_UPLOAD_BYTES - 2) + b'"'
        self.assertEqual(self.upload(raw).status_code, 200)
        self.assertEqual(self.upload(raw + b" ").status_code, 413)
        self.assertEqual(self.upload(raw + b" " * (128 * 1024)).status_code, 413)

    def test_large_file_crosses_spooling_threshold(self):
        raw = b'"' + b"x" * (600 * 1024) + b'"'
        response = self.upload(raw)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["text"], raw.decode())

    def test_browser_guards(self):
        for headers in (
            {},
            {**self.headers, "X-Quilter-Upload": "wrong"},
            {**self.headers, "Origin": "null"},
            {**self.headers, "Origin": "https://untrusted.invalid"},
            {**self.headers, "Origin": "http://localhost:8080"},
            {**self.headers, "Sec-Fetch-Site": "cross-site"},
            {**self.headers, "Sec-Fetch-Site": "same-site"},
        ):
            with self.subTest(headers=headers):
                self.assertEqual(self.upload(headers=headers).status_code, 403)

    def test_cli_header_without_browser_headers(self):
        self.assertEqual(self.upload(headers={"X-Quilter-Upload": "1"}).status_code, 200)

    def test_host_restriction(self):
        response = self.client.post(
            "/api/upload", base_url="http://untrusted.invalid",
            headers={"X-Quilter-Upload": "1"},
        )
        self.assertEqual(response.status_code, 400)

    def test_exactly_one_file_and_no_fields(self):
        for data in (
            {},
            {"file": (io.BytesIO(b"{}"), "")},
            {"other": (io.BytesIO(b"{}"), "sample.json")},
            MultiDict([("file", (io.BytesIO(b"{}"), "one.json")),
                       ("file", (io.BytesIO(b"{}"), "two.json"))]),
            {"file": (io.BytesIO(b"{}"), "sample.json"), "note": "extra"},
        ):
            response = self.client.post(
                "/api/upload", base_url="http://localhost:5173", headers=self.headers,
                data=data, content_type="multipart/form-data",
            )
            self.assertIn(response.status_code, (400, 413))

    def post_text(self, raw, headers=None):
        return self.client.post(
            "/api/upload", base_url="http://localhost:5173",
            headers=self.headers if headers is None else headers,
            data=raw, content_type="application/json; charset=utf-8",
        )

    def test_api_info(self):
        for path in ("/api", "/api/", "/api/upload"):
            info = self.client.get(path).json
            self.assertEqual(info["endpoint"], "POST /api/upload")
            self.assertEqual(info["maxBytes"], MAX_UPLOAD_BYTES)

    def test_json_body_preserves_text(self):
        raw = ' { "name": "Café", "id": 12345678901234567890 } '
        self.assertEqual(self.post_text(raw.encode()).json, {"text": raw})
        self.assertEqual(self.post_text(b"null", {"X-Quilter-Upload": "1"}).json,
                         {"text": "null"})

    def test_json_body_invalid(self):
        for raw in (b"", b"{", b"NaN", b"\xff", b"[" * 2000):
            self.assertEqual(self.post_text(raw).status_code, 400)
        self.assertIn("line 2", self.post_text(b"{\n}x").json["error"])

    def test_json_body_guards(self):
        for headers in ({}, {**self.headers, "Origin": "https://untrusted.invalid"},
                        {**self.headers, "Sec-Fetch-Site": "cross-site"}):
            self.assertEqual(self.post_text(b"{}", headers).status_code, 403)

    def test_json_body_limit(self):
        raw = b"{}" + b" " * (MAX_UPLOAD_BYTES - 2)
        self.assertEqual(self.post_text(raw).status_code, 200)
        self.assertEqual(self.post_text(raw + b" ").status_code, 413)

    def test_wrong_content_type(self):
        response = self.client.post(
            "/api/upload", base_url="http://localhost:5173", headers=self.headers,
            data="{}", content_type="text/plain",
        )
        self.assertEqual(response.status_code, 415)

    def test_response_headers_on_success_and_errors(self):
        for response in (self.upload(), self.upload(b"bad"), self.upload(headers={})):
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")


if __name__ == "__main__":
    unittest.main()
