"""VS Code stdio adapter for the reviewed backend test container."""

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import zipfile


ROOT = Path("/workspaces/Quilter")
# Pure Python files from the Codespace's Microsoft Python Debugger extension,
# checked against its debugpy 1.8.20 RECORD. No native helpers or host mounts.
DEBUGPY_HASH = "7e2262424dd1f772369897e5e6bd00a75d7c936e03f2b5d60449b78059658f20"


def debugger_archive():
    extensions = Path("/home/codespace/.vscode-remote/extensions")
    for source in extensions.glob("ms-python.debugpy-*/bundled/libs/debugpy"):
        digest = hashlib.sha256()
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(source.rglob("*.py"), key=str):
                name = path.relative_to(source.parent).as_posix()
                data = path.read_bytes()
                digest.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
                archive.writestr(name, data)
        if digest.hexdigest() == DEBUGPY_HASH:
            return buffer.getvalue()
    raise RuntimeError("Reviewed debugpy sources unavailable. Check the Codespace Python Debugger extension.")


# Keep the existing bounded /tmp available for multipart uploads.
# Read exactly the archive prefix, leaving the following DAP frames on stdin.
BOOTSTRAP = """
import io, os, sys, zipfile
data = bytearray()
size = int(sys.argv[1])
while len(data) < size:
    chunk = os.read(0, size - len(data))
    if not chunk:
        sys.exit('Incomplete debugger archive')
    data.extend(chunk)
with zipfile.ZipFile(io.BytesIO(data)) as archive:
    archive.extractall('/dev/shm/editor')
os.environ.update(PYTHONPATH='/dev/shm/editor', PYDEVD_USE_CYTHON='NO')
os.execv(sys.executable, [sys.executable, '-m', 'debugpy.adapter'])
"""


def forward_requests(stream):
    # VS Code can resolve launch variables and environment on the host.
    # Replace the launch payload completely before it enters the container.
    source = os.fdopen(os.dup(0), "rb")
    with stream:
        while header := source.readline():
            if not header.lower().startswith(b"content-length:") or source.readline() != b"\r\n":
                raise ValueError("Invalid debug protocol header")
            size = int(header.split(b":")[1])
            if not 0 < size <= 16 * 1024 * 1024:
                raise ValueError("Invalid debug protocol length")
            request = json.loads(source.read(size))
            if request.get("command") == "launch":
                request["arguments"] = {
                    "name": "Quilter tests", "type": "debugpy", "request": "launch",
                    "console": "internalConsole", "cwd": "/app", "module": "unittest",
                    "args": ["discover", "-s", "tests", "-v"], "justMyCode": True,
                    "subProcess": False, "redirectOutput": True,
                    "pathMappings": [{"localRoot": str(ROOT / "backend"), "remoteRoot": "/app"}],
                }
            payload = json.dumps(request).encode()
            stream.write(f"Content-Length: {len(payload)}\r\n\r\n".encode() + payload)
            stream.flush()


def run_adapter(command, env):
    archive = debugger_archive()
    with subprocess.Popen(command + [
        "run", "--rm", "--no-deps", "--pull", "never", "-T", "backend",
        "/opt/venv/bin/python", "-c", BOOTSTRAP, str(len(archive)),
    ], cwd=ROOT, env=env, stdin=subprocess.PIPE) as process:
        process.stdin.write(archive)
        process.stdin.flush()
        threading.Thread(target=forward_requests, args=(process.stdin,), daemon=True).start()
        return process.wait()


if __name__ == "__main__":
    os.chdir(ROOT)
    os.execl(str(ROOT / "boot"), "boot", "adapter")
