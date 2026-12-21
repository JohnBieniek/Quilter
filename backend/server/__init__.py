import json

from flask import Flask, abort, request
from .demo import DesignError, review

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
            "error": "Send one JSON document of 10 MiB or less."
        }, 413

    @app.get("/api", strict_slashes=False)
    @app.get("/api/upload")
    def api_info():
        return {
            "endpoint": "POST /api/upload",
            "demo": "POST /api/demo · PCB candidates in mm · 1 MiB",
            "headers": {UPLOAD_HEADER: "1"},
            "body": {
                "application/json": "UTF-8 JSON text",
                "multipart/form-data": "One JSON file in the file field",
            },
            "maxBytes": MAX_UPLOAD_BYTES,
            "response": {"text": "Original JSON text"},
        }

    @app.post("/api/upload")
    @app.post("/api/demo")
    def upload_json():
        """Validate one same-origin JSON upload and return its text."""
        # A custom header prevents cross-site HTML forms from reaching the parser.
        # It is a browser request guard, not authentication or a shared secret.
        if request.headers.get(UPLOAD_HEADER) != "1":
            return {"error": "Include the X-Quilter-Upload header with value 1."}, 403

        if request.headers.get("Sec-Fetch-Site") not in (None, "same-origin"):
            return {"error": "Cross-origin uploads are not allowed."}, 403

        origin = request.headers.get("Origin")
        if origin is not None and origin != request.host_url.rstrip("/"):
            return {"error": "Cross-origin uploads are not allowed."}, 403

        demo = request.path == "/api/demo"
        limit = 1024 * 1024 if demo else MAX_UPLOAD_BYTES
        if request.mimetype == "application/json":
            raw = request.stream.read(limit + 1)
        elif request.mimetype == "multipart/form-data":
            uploads = request.files.getlist("file")
            if (
                request.form
                or len(request.files) != 1
                or len(uploads) != 1
                or not uploads[0].filename
            ):
                return {"error": "Choose one JSON file."}, 400
            raw = uploads[0].read(limit + 1)
        else:
            return {"error": "Use application/json or multipart/form-data."}, 415

        if len(raw) > limit:
            if demo:
                return {"error": "Demo designs must be 1 MiB or less."}, 413
            abort(413)

        try:
            source = raw.decode("utf-8-sig")
            if demo:
                return review(source, _reject_constant, graph=request.args.get("view") == "graph")
            json.loads(
                source, parse_constant=_reject_constant, parse_int=str, parse_float=str
            )
        except DesignError as error:
            return {"error": str(error)}, 400
        except json.JSONDecodeError as error:
            return {"error": f"Invalid JSON at line {error.lineno}, column {error.colno}."}, 400
        except (ValueError, RecursionError):
            return {"error": "Enter valid UTF-8 JSON."}, 400

        return {"text": source}

    return app
