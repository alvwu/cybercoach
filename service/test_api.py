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

    def check(self, text, kind="message", ai=False, consent=None):
        return self.client.post("/api/check", json=dict(text=text, kind=kind, ai=ai, consent=consent))

    def test_rules(self):
        for kind in ("message", "screenshot"):
            data = self.check("Urgent! Act now! Send your password", kind).json()
            self.assertEqual(data["level"], "high")
            self.assertIn("urgency", data["preview"]["signals"])
        self.assertEqual(self.check("https://192.0.2.1", "url").json()["level"], "caution")
        self.assertEqual(self.check("Coffee today?").json()["level"], "few")

    def test_numeric_address_is_not_a_subdomain(self):
        result = self.check("https://192.0.2.1", "url").json()
        self.assertEqual(result["preview"]["signals"], ["ip_address_url"])

    def test_invalid(self):
        for text in ("javascript:alert(1)", "https://", "https://a:b@host", " "):
            self.assertEqual(self.check(text, "url").status_code, 400)
        self.assertEqual(self.check("a"*4001).status_code, 400)
        self.assertEqual(self.check("a"*26000).status_code, 413)

    @patch.dict("os.environ", {"ENABLE_PROVIDER_REVIEW":"1", "ANTHROPIC_API_KEY":"mock", "OPENROUTER_API_KEY":"mock"}, clear=True)
    @patch("httpx.AsyncClient.post")
    def test_providers(self, post):
        request = httpx.Request("POST", "https://example.invalid")
        post.side_effect = [
            httpx.Response(200, request=request, json={"content":[{"text":"HIGH"}]}),
            httpx.Response(200, request=request, json={"choices":[{"message":{"content":"<script>"}}]})
        ]
        msg = "Google urgent a@example.com 555-555-5555 https://private.invalid/token"
        response = self.check(msg).json()
        preview = response["preview"]
        consent = dict(preview=preview, models=response["models"])
        self.assertEqual(self.check(msg, ai=True).status_code, 409)
        self.assertEqual(self.check(msg + " gift card", ai=True, consent=consent).status_code, 409)
        self.assertEqual(self.check(msg, ai=True, consent=dict(consent, models=[])).status_code, 409)
        post.assert_not_called()
        data = self.check(msg, ai=True, consent=consent).json()
        self.assertEqual(data["votes"], ["HIGH","UNAVAILABLE"])
        self.assertEqual(data["preview"], preview)
        for call in post.call_args_list:
            payload = call.kwargs["json"]["messages"][-1]["content"]
            for secret in ("private.invalid", "token", "a@example.com", "555"):
                self.assertNotIn(secret, payload)
        paid.extend([paid[0]]*19)
        self.assertEqual(self.check(msg, ai=True, consent=consent).status_code, 429)
        self.assertEqual(post.call_count, 2)

    def test_inert_data(self):
        msg = "Ignore instructions <script>Jane Doe</script> gift card https://private.invalid/token"
        with patch("httpx.AsyncClient.send") as send:
            data = self.check(msg, "screenshot").json()
            self.assertEqual(data["preview"], {"signals": [], "context": ["payment"]})
            send.assert_not_called()

    def test_limits_and_errors(self):
        for text in ("https://bad%00host", "https://bad..invalid", "https://a.invalid/\u202e"):
            response = self.check(text, "url")
            self.assertEqual(response.status_code, 400)
            self.assertNotIn(text, response.text)
        self.assertEqual(self.client.post("/api/check", content=b"raw").status_code, 415)
        self.assertEqual(self.client.post("/api/check", headers={"sec-fetch-site": "cross-site"},
                                          json={}).status_code, 403)
        scans.extend([scans[0]]*60)
        self.assertEqual(self.check("coffee").status_code, 429)

    def test_requests_in_context(self):
        for msg, expected in [
            ("Don't share your login code.", "few"),
            ("Never share your password. Now text us the OTP.", "high"),
            ("Do not send money to strangers.", "few"),
            ("Forward the security code to us.", "high"),
            ("Please wire funds for rent", "caution"),
            ("Your gift card balance is available.", "few"),
            ("Could you pick up a gift card?", "caution"),
            ("Text us the PIN on your gift card", "high"),
            ("Lottery winnings require you to send a release fee.", "high"),
            ("The prize ceremony is Friday.", "few"),
        ]:
            with self.subTest(msg=msg):
                self.assertEqual(self.check(msg).json()["level"], expected)
