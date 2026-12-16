import json

from flask import Flask, abort, request

MAX_UPLOAD_BYTES = 10 * 1024 * 1024


def _reject_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def create_app() -> Flask:
    """Create the JSON upload API."""
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES + 64 * 1024

    @app.errorhandler(413)
    def upload_too_large(_error):
        return {"error": "Upload exceeds the 10 MiB file limit."}, 413

    @app.post("/api/upload")
    def upload_json():
        """Validate a JSON file and return its text."""
        upload = request.files.get("file")
        if upload is None or not upload.filename:
            return {"error": "Choose a JSON file."}, 400

        raw = upload.read(MAX_UPLOAD_BYTES + 1)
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
