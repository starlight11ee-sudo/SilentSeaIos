import json
import plistlib
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

from silentsea.ui import create_server, run_ui


class BrowserUITests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.server, self.token = create_server(workspace=self.root)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp_dir.cleanup()

    def get(self, path, token=None):
        headers = {}
        if token is not None:
            headers["X-SilentSea-Token"] = token
        request = urllib.request.Request(self.base_url + path, headers=headers)
        return urllib.request.urlopen(request, timeout=3)

    def post(self, path, payload, token=None):
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["X-SilentSea-Token"] = token
        request = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(payload).encode(),
            headers=headers,
            method="POST",
        )
        return urllib.request.urlopen(request, timeout=3)

    def test_ui_requires_unguessable_session_link(self):
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.get("/")
        self.assertEqual(error.exception.code, 403)

        response = self.get(f"/?key={self.token}")
        self.assertEqual(response.status, 200)
        self.assertIn(b"SilentSea", response.read())
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_status_api_requires_session_token(self):
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.get("/api/status")
        self.assertEqual(error.exception.code, 403)

        response = self.get("/api/status", self.token)
        result = json.loads(response.read())
        self.assertIn("python", result)
        self.assertEqual(result["pairing"], "stopped")
        self.assertEqual(result["signing"], "in progress")

    def test_app_id_format_endpoint(self):
        good = self.post(
            "/api/app-id", {"identifier": "com.example.silentsea"}, self.token
        )
        self.assertTrue(json.loads(good.read())["valid"])

        bad = self.post(
            "/api/app-id", {"identifier": "bad_bundle_id"}, self.token
        )
        self.assertFalse(json.loads(bad.read())["valid"])

    def test_ipa_info_is_read_only_and_scoped_to_workspace(self):
        ipa_path = self.root / "sample.ipa"
        with zipfile.ZipFile(ipa_path, "w") as archive:
            archive.writestr(
                "Payload/Sample.app/Info.plist",
                plistlib.dumps(
                    {
                        "CFBundleIdentifier": "com.example.sample",
                        "CFBundleName": "Sample",
                        "CFBundleShortVersionString": "1.2",
                        "CFBundleVersion": "7",
                    }
                ),
            )

        response = self.post(
            "/api/ipa-info", {"path": str(ipa_path)}, self.token
        )
        result = json.loads(response.read())
        self.assertEqual(result["info"]["bundleId"], "com.example.sample")
        self.assertIn("signature verify nahi hui", result["message"])

        outside = Path(self.temp_dir.name).parent / "outside.ipa"
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.post("/api/ipa-info", {"path": str(outside)}, self.token)
        self.assertEqual(error.exception.code, 403)

    def test_write_api_rejects_missing_token(self):
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.post("/api/app-id", {"identifier": "com.example.app"})
        self.assertEqual(error.exception.code, 403)

    def test_pairing_start_status_and_stop_routes(self):
        class FakePairing:
            def __init__(self, _path):
                self.current = {
                    "state": "discoverable",
                    "message": "Pair with SilentSea",
                    "code": None,
                }

            def start(self):
                return None

            def status(self):
                return dict(self.current)

            def stop(self):
                self.current = {
                    "state": "stopped",
                    "message": "Pairing band kar di.",
                    "code": None,
                }

        with patch("silentsea.ui.PairingHost", FakePairing):
            started = self.post("/api/pairing/start", {}, self.token)
            self.assertEqual(json.loads(started.read())["state"], "discoverable")

            status = self.get("/api/pairing/status", self.token)
            self.assertEqual(json.loads(status.read())["state"], "discoverable")

            stopped = self.post("/api/pairing/stop", {}, self.token)
            self.assertEqual(json.loads(stopped.read())["state"], "stopped")

    def test_pip_install_rejects_option_injection(self):
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.post(
                "/api/pip-install",
                {"package": "--index-url=https://example.invalid"},
                self.token,
            )
        self.assertEqual(error.exception.code, 400)

    def test_ui_reports_when_ashell_browser_command_is_missing(self):
        with patch("silentsea.ui.subprocess.run", side_effect=FileNotFoundError):
            self.assertEqual(run_ui(port=0), 1)


if __name__ == "__main__":
    unittest.main()
