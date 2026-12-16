import json

from flask import Flask, abort, request

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
UPLOAD_HEADER = "X-Quilter-Upload"


def _reject_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def create_app() -> Flask:
    """Create the local JSON upload API."""
    app = Flask(__name__)
    app.config.update(
        MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES + 64 * 1024,
        # Leave room for Werkzeug's 64 KiB read buffer and multipart boundaries.
        MAX_FORM_MEMORY_SIZE=128 * 1024,
        MAX_FORM_PARTS=1,
        TRUSTED_HOSTS=["localhost", "127.0.0.1", "[::1]"],
    )

    @app.after_request
    def protect_response(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.errorhandler(413)
    def upload_too_large(_error):
        return {
            "error": "Upload one JSON file of 10 MiB or less, without extra form fields."
        }, 413

    @app.post("/api/upload")
    def upload_json():
        """Validate one same-origin JSON upload and return its text."""
        # A custom header prevents cross-site HTML forms from reaching the parser.
        # It is a browser request guard, not authentication or a shared secret.
        if request.headers.get(UPLOAD_HEADER) != "1":
            return {"error": "Upload files through the local application."}, 403

        if request.headers.get("Sec-Fetch-Site") not in (None, "same-origin"):
            return {"error": "Cross-origin uploads are not allowed."}, 403

        origin = request.headers.get("Origin")
        if origin is not None and origin != request.host_url.rstrip("/"):
            return {"error": "Cross-origin uploads are not allowed."}, 403

        if request.mimetype != "multipart/form-data":
            return {"error": "Upload one JSON file using multipart/form-data."}, 415

        uploads = request.files.getlist("file")
        if (
            request.form
            or len(request.files) != 1
            or len(uploads) != 1
            or not uploads[0].filename
        ):
            return {"error": "Choose one JSON file."}, 400

        raw = uploads[0].read(MAX_UPLOAD_BYTES + 1)
        if len(raw) > MAX_UPLOAD_BYTES:
            abort(413)

        try:
            source = raw.decode("utf-8-sig")
            json.loads(
                source, parse_constant=_reject_constant, parse_int=str, parse_float=str
            )
        except (ValueError, RecursionError):
            return {"error": "Choose a valid UTF-8 JSON file."}, 400

        return {"text": source}

    return app
