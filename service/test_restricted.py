import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from .api import scans
from .restricted import create_app, failures


class RestrictedTest(unittest.TestCase):
    def setUp(self):
        scans.clear()
        failures.clear()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        (root / "index.html").write_text("private-preview")
        (root / "asset.js").write_text("private-asset")
        self.client = TestClient(create_app(root))
        env = patch.dict(os.environ, {}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.password = secrets.token_hex(32)
        self.auth = ("tester", self.password)

    def test_fail_closed(self):
        for path in ["/", "/asset.js", "/docs", "/openapi.json", "/api/check", "/anything"]:
            self.assertEqual(self.client.get(path, auth=self.auth).status_code, 503)
        os.environ["PREVIEW_PASSWORD"] = "short"
        self.assertEqual(self.client.post("/api/check").status_code, 503)
        os.environ["PREVIEW_PASSWORD"] = self.password
        for path in ["/", "/asset.js", "/api/check", "/api/check/", "/docs", "/openapi.json"]:
            self.assertEqual(self.client.get(path).status_code, 401)
        self.assertEqual(self.client.post("/api/check").status_code, 401)
        self.assertEqual(self.client.get("/", auth=("tester", "wrong")).status_code, 401)
        self.assertEqual(self.client.get("/", auth=self.auth).text, "private-preview")
        self.assertEqual(self.client.get("/asset.js", auth=self.auth).text, "private-asset")
        self.assertEqual(self.client.get("/docs", auth=self.auth).status_code, 404)

    @patch("httpx.AsyncClient.send")
    def test_no_provider_or_echo(self, send):
        os.environ.update(PREVIEW_PASSWORD=self.password, ENABLE_PROVIDER_REVIEW="1",
                          OPENROUTER_API_KEY="mock",
                          ANTHROPIC_API_KEY="mock")
        body = dict(kind="message", text="synthetic@example.invalid")
        response = self.client.post("/api/check", auth=self.auth, json=body)
        self.assertEqual(response.status_code, 200)
        self.assertIn("no-store", response.headers["cache-control"])
        self.assertNotIn(body["text"], response.text)
        self.assertNotIn(self.password, response.text)
        self.assertEqual(response.json()["models"], [])
        self.assertEqual(self.client.post("/api/check", auth=self.auth, json=body,
                         headers={"sec-fetch-site": "cross-site"}).status_code, 403)
        body["ai"] = True
        self.assertEqual(self.client.post("/api/check", auth=self.auth, json=body).status_code, 409)
        send.assert_not_called()

    def test_repeated_failed_access(self):
        os.environ["PREVIEW_PASSWORD"] = self.password
        for _ in range(20):
            self.assertEqual(self.client.get("/").status_code, 401)
        self.assertEqual(self.client.get("/").status_code, 429)
        self.assertEqual(self.client.get("/", auth=self.auth).status_code, 200)

    def test_context(self):
        os.environ["PREVIEW_PASSWORD"] = self.password
        for msg, expected in [
            ("Redelivery fee via SMS for this parcel", "high"),
            ("The parcel is at reception", "few"),
            ("Schedule screen sharing with a technician", "caution"),
            ("A direct deposit for wages was received", "few"),
            ("Call tech support about a virus alert", "high"),
            ("Job offer for an evening shift", "caution"),
            ("https://google.com.billing.example.invalid/", "high"),
            ("https://support.google.com/", "few"),
        ]:
            with self.subTest(msg=msg):
                data = self.client.post("/api/check", auth=self.auth,
                                        json=dict(kind="message", text=msg)).json()
                self.assertEqual(data["level"], expected)
