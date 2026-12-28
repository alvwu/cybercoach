import unittest
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from .api import app, paid, scans


class Check(unittest.TestCase):
    def setUp(self):
        scans.clear()
        paid.clear()
        self.client = TestClient(app)

    def check(self, text, kind="message", ai=False):
        return self.client.post("/api/check", json=dict(text=text, kind=kind, ai=ai))

    def test_rules(self):
        for kind in ("message", "screenshot"):
            data = self.check("Urgent! Act now! Send your password", kind).json()
            self.assertEqual(data["level"], "high")
            self.assertIn("urgency", data["preview"]["signals"])
        self.assertEqual(self.check("https://192.0.2.1", "url").json()["level"], "caution")
        self.assertEqual(self.check("Coffee today?").json()["level"], "few")

    def test_invalid(self):
        for text in ("javascript:alert(1)", "https://", "https://a:b@host", " "):
            self.assertEqual(self.check(text, "url").status_code, 400)
        self.assertEqual(self.check("a"*4001).status_code, 400)
        self.assertEqual(self.check("a"*26000).status_code, 413)

    @patch.dict("os.environ", {"ANTHROPIC_API_KEY":"mock", "OPENROUTER_API_KEY":"mock"}, clear=True)
    @patch("httpx.AsyncClient.post")
    def test_providers(self, post):
        request = httpx.Request("POST", "https://example.invalid")
        post.side_effect = [
            httpx.Response(200, request=request, json={"content":[{"text":"HIGH"}]}),
            httpx.Response(200, request=request, json={"choices":[{"message":{"content":"<script>"}}]})
        ]
        msg = "Google urgent a@example.com 555-555-5555 https://private.invalid/token"
        preview = self.check(msg).json()["preview"]
        post.assert_not_called()
        data = self.check(msg, ai=True).json()
        self.assertEqual(data["votes"], ["HIGH","UNAVAILABLE"])
        self.assertEqual(data["preview"], preview)
        for call in post.call_args_list:
            payload = call.kwargs["json"]["messages"][-1]["content"]
            for secret in ("private.invalid", "token", "a@example.com", "555"):
                self.assertNotIn(secret, payload)
        paid.extend([paid[0]]*19)
        self.assertEqual(self.check(msg, ai=True).status_code, 429)
        self.assertEqual(post.call_count, 2)
