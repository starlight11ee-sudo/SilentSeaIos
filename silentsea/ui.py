"""A localhost-only web UI opened in a-Shell's built-in browser."""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from silentsea.core import inspect_ipa, valid_app_id
from silentsea.pairing.host import PairingHost


_MAX_BODY = 16 * 1024
_PACKAGE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_PIP_STATUS_SECONDS = 4


def create_server(port: int = 0, workspace: Path | None = None):
    """Build a loopback server and its unguessable per-run browser token."""
    token = secrets.token_urlsafe(32)
    project_root = Path(workspace or Path(__file__).resolve().parent.parent).resolve()
    documents = (Path.home() / "Documents").resolve()
    page_path = Path(__file__).resolve().parent / "web" / "index.html"
    pairing_lock = threading.Lock()
    active_pairing: PairingHost | None = None

    class Handler(BaseHTTPRequestHandler):
        server_version = "SilentSea"

        def log_message(self, _format: str, *_args: object) -> None:
            return

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, value: dict[str, object]) -> None:
            self._send(
                status,
                json.dumps(value, ensure_ascii=True).encode("utf-8"),
                "application/json; charset=utf-8",
            )

        def _authorized(self) -> bool:
            return hmac.compare_digest(self.headers.get("X-SilentSea-Token", ""), token)

        def do_GET(self) -> None:
            nonlocal active_pairing
            request = urlsplit(self.path)
            if request.path == "/":
                query_token = parse_qs(request.query).get("key", [""])[0]
                if not hmac.compare_digest(query_token, token):
                    self._send(403, b"Session link expired.", "text/plain; charset=utf-8")
                    return
                try:
                    page = page_path.read_bytes()
                except OSError as error:
                    self._json(500, {"error": f"UI file nahi parhi ja saki: {error}"})
                    return
                self._send(200, page, "text/html; charset=utf-8")
                return

            if request.path == "/api/pairing/status":
                if not self._authorized():
                    self._json(403, {"error": "Access nahi mila."})
                    return
                with pairing_lock:
                    pairing = active_pairing
                result = (
                    pairing.status()
                    if pairing is not None
                    else {
                        "state": "stopped",
                        "message": "Pairing abhi start nahi hui.",
                        "code": None,
                    }
                )
                self._json(200, result)
                return

            if request.path != "/api/status" or not self._authorized():
                self._json(404 if request.path != "/api/status" else 403, {"error": "Access nahi mila."})
                return

            try:
                result = subprocess.run(
                    [sys.executable, "-m", "pip", "--version"],
                    capture_output=True,
                    text=True,
                    timeout=_PIP_STATUS_SECONDS,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                result = None
            except OSError as error:
                self._json(500, {"error": f"Python/pip check nahi ho saka: {error}"})
                return
            self._json(
                200,
                {
                    "app": "SilentSea",
                    "python": sys.version.split()[0],
                    "runtime": "a-Shell" if os.environ.get("TERM_PROGRAM") == "a-Shell" else "Python",
                    "pip": (
                        result.stdout.strip()
                        if result is not None and result.returncode == 0
                        else "pip check nahi ho saka"
                        if result is None
                        else "pip dastiyab nahi"
                    ),
                    "pairing": (
                        active_pairing.status()["state"]
                        if active_pairing is not None
                        else "stopped"
                    ),
                    "signing": "in progress",
                },
            )

        def do_POST(self) -> None:
            nonlocal active_pairing
            if not self._authorized():
                self._json(403, {"error": "Session token ghalat hai."})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._json(400, {"error": "Request size samajh nahi aaya."})
                return
            if not 0 < length <= _MAX_BODY:
                self._json(413, {"error": "Request khaali hai ya bohat bara hai."})
                return
            try:
                payload = json.loads(self.rfile.read(length))
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._json(400, {"error": "Request JSON theek nahi."})
                return
            if not isinstance(payload, dict):
                self._json(400, {"error": "Request object hona chahiye."})
                return

            request = urlsplit(self.path)
            if request.path == "/api/pairing/start":
                with pairing_lock:
                    if active_pairing is not None and active_pairing.status()["state"] not in ("stopped", "failed", "paired"):
                        self._json(409, {"error": "Pairing pehle se chal rahi hai."})
                        return
                    pairing_dir = Path.home() / "Documents" / "SilentSea"
                    try:
                        pairing = PairingHost(pairing_dir)
                        pairing.start()
                    except (OSError, RuntimeError, ValueError) as error:
                        self._json(503, {"error": f"Pairing start nahi hui: {error}"})
                        return
                    active_pairing = pairing
                self._json(200, pairing.status())
                return

            if request.path == "/api/pairing/stop":
                with pairing_lock:
                    pairing = active_pairing
                if pairing is not None:
                    pairing.stop()
                    active_pairing = None
                self._json(200, {"state": "stopped", "message": "Pairing band kar di."})
                return

            if request.path == "/api/app-id":
                identifier = payload.get("identifier")
                if not isinstance(identifier, str) or not valid_app_id(identifier):
                    self._json(200, {"valid": False, "message": "App ID ka format theek nahi."})
                    return
                self._json(
                    200,
                    {
                        "valid": True,
                        "message": "Format theek lagta hai; Apple account mein register nahi hui.",
                        "identifier": identifier,
                    },
                )
                return

            if request.path == "/api/ipa-info":
                file_path = payload.get("path")
                if not isinstance(file_path, str) or len(file_path) > 4096:
                    self._json(400, {"error": "File ka path theek nahi."})
                    return
                try:
                    target = Path(file_path).expanduser().resolve()
                except OSError as error:
                    self._json(400, {"error": f"File path khol nahi saka: {error}"})
                    return
                if not any(_is_within(target, root) for root in (documents, project_root)):
                    self._json(403, {"error": "Sirf a-Shell Documents ya SilentSea folder ki file khol sakte ho."})
                    return
                try:
                    info = inspect_ipa(target)
                except (OSError, ValueError) as error:
                    self._json(400, {"error": str(error)})
                    return
                self._json(200, {"info": info, "message": "Basic metadata; signature verify nahi hui."})
                return

            if request.path == "/api/pip-install":
                package = payload.get("package")
                if not isinstance(package, str) or not _PACKAGE_NAME.fullmatch(package):
                    self._json(400, {"error": "Package name mein sirf letters, numbers, dot, underscore ya hyphen hon."})
                    return
                try:
                    result = subprocess.run(
                        [
                            sys.executable,
                            "-m",
                            "pip",
                            "install",
                            "--disable-pip-version-check",
                            package,
                        ],
                        capture_output=True,
                        text=True,
                        timeout=120,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    self._json(504, {"error": "pip install 120 seconds baad rok di gayi."})
                    return
                except OSError as error:
                    self._json(500, {"error": f"pip start nahi ho saka: {error}"})
                    return
                self._json(
                    200 if result.returncode == 0 else 400,
                    {
                        "ok": result.returncode == 0,
                        "output": (result.stdout + result.stderr)[-8000:],
                    },
                )
                return

            self._json(404, {"error": "Yeh action mojood nahi."})

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    server.pairing_cleanup = lambda: _stop_pairing(pairing_lock, lambda: active_pairing)
    return server, token


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _stop_pairing(lock: threading.Lock, get_pairing):
    with lock:
        pairing = get_pairing()
    if pairing is not None:
        pairing.stop()


def run_ui(port: int = 0, serve_only: bool = False) -> int:
    server, token = create_server(port)
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/?key={token}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        if serve_only:
            print(f"SilentSea test UI: {url}", flush=True)
        else:
            try:
                subprocess.run(["internalbrowser", url], check=True)
            except (OSError, subprocess.CalledProcessError):
                print(
                    "a-Shell internalbrowser nahi khula. Is command ko a-Shell mein chalao.",
                    file=sys.stderr,
                )
                return 1
            print(
                "SilentSea UI a-Shell browser mein khul gayi. Band karne ke liye Ctrl-C dabao.",
                flush=True,
            )
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        return 0
    finally:
        server.pairing_cleanup()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
