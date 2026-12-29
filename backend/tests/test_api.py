import io
import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from codeshield import server


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.db_patch = patch.object(server, "DB_PATH", Path(cls.temp.name) / "test.sqlite3")
        cls.db_patch.start()
        server.initialize()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.db_patch.stop()
        cls.temp.cleanup()

    def call(self, path, method="GET", data=None, token=None):
        headers = {}
        body = None
        if data is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(data).encode()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(self.base + path, method=method, headers=headers, data=body)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def call_raw(self, path, body, token):
        request = urllib.request.Request(
            self.base + path,
            method="POST",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/zip"},
            data=body,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def test_auth_scan_progress_and_owner_isolation(self):
        status, created = self.call(
            "/api/auth/register",
            "POST",
            {"email": "owner@example.test", "password": "un mot de passe solide"},
        )
        self.assertEqual(status, 201)
        token = created["token"]
        status, project = self.call(
            "/api/projects",
            "POST",
            {
                "name": "Projet de test",
                "files": [
                    {
                        "path": "app.py",
                        "content": 'password = "this-is-a-test-secret"\n',
                    }
                ],
            },
            token,
        )
        self.assertEqual(status, 201)
        scan_id = project["scanId"]
        scan = None
        for _ in range(50):
            status, response = self.call(f"/api/scans/{scan_id}", token=token)
            self.assertEqual(status, 200)
            scan = response["scan"]
            if scan["status"] in {"completed", "failed"}:
                break
            time.sleep(0.02)
        self.assertEqual(scan["status"], "completed")
        self.assertEqual(scan["findings"][0]["file"], "app.py")
        self.assertEqual(scan["findings"][0]["line"], 1)

        _, other = self.call(
            "/api/auth/register",
            "POST",
            {"email": "other@example.test", "password": "un autre mot de passe sûr"},
        )
        status, response = self.call(f"/api/scans/{scan_id}", token=other["token"])
        self.assertEqual(status, 404)
        self.assertIn("introuvable", response["error"])

    def test_api_rejects_requests_without_authentication(self):
        status, response = self.call("/api/projects")
        self.assertEqual(status, 401)
        self.assertIn("Authentification", response["error"])

    def test_health_endpoint_is_public_and_checks_database(self):
        status, response = self.call("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(response["status"], "ok")
        self.assertEqual(response["service"], "codeshield-api")
        self.assertIn("timestamp", response)

    def test_logout_revokes_the_server_session(self):
        _, account = self.call(
            "/api/auth/register",
            "POST",
            {"email": "logout@example.test", "password": "un mot de passe solide"},
        )
        status, login = self.call(
            "/api/auth/login",
            "POST",
            {"email": "logout@example.test", "password": "un mot de passe solide"},
        )
        self.assertEqual(status, 200)
        self.assertNotEqual(account["token"], login["token"])
        account = login
        status, response = self.call("/api/auth/logout", "POST", {}, account["token"])
        self.assertEqual(status, 200)
        self.assertTrue(response["ok"])
        status, response = self.call("/api/projects", token=account["token"])
        self.assertEqual(status, 401)

    def test_zip_import_scans_files_and_rejects_traversal(self):
        _, account = self.call(
            "/api/auth/register",
            "POST",
            {"email": "zip@example.test", "password": "un mot de passe solide"},
        )
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as zipped:
            zipped.writestr("source/app.py", 'password = "archive-test-secret"\n')
        status, response = self.call_raw(
            "/api/import/zip?name=Archive%20de%20test", archive.getvalue(), account["token"]
        )
        self.assertEqual(status, 202)
        scan_id = response["scanId"]
        for _ in range(50):
            status, result = self.call(f"/api/scans/{scan_id}", token=account["token"])
            self.assertEqual(status, 200)
            if result["scan"]["status"] in {"completed", "failed"}:
                break
            time.sleep(0.02)
        self.assertEqual(result["scan"]["status"], "completed")
        self.assertEqual(result["scan"]["findings"][0]["file"], "source/app.py")

        unsafe = io.BytesIO()
        with zipfile.ZipFile(unsafe, "w") as zipped:
            zipped.writestr("../outside.py", "password = 'never-extracted'")
        status, error = self.call_raw(
            "/api/import/zip?name=Archive%20invalide", unsafe.getvalue(), account["token"]
        )
        self.assertEqual(status, 400)
        self.assertIn("chemin", error["error"])


if __name__ == "__main__":
    unittest.main()
