"""Console pulpit: loopback Host, CSRF token, ready=false (never PASS)."""

from __future__ import annotations

import json
import threading
import unittest
from http.client import HTTPConnection

from proofpack.dashboard.server import DashboardHandler, scratch_map


class ConsolePulpitTests(unittest.TestCase):
    def test_scratch_map_ready_false(self) -> None:
        m = scratch_map()
        self.assertTrue(m["ok"])
        self.assertIs(m["ready"], False)
        self.assertIn("journal_path", m)
        low = json.dumps(m).lower()
        self.assertIn("not pass", low)
        self.assertNotIn('"status": "pass"', low)
        self.assertNotIn("this is a pass", low)

    def test_health_and_csrf_on_live_server(self) -> None:
        # Bind ephemeral port via ThreadingHTTPServer wrapper used by handler.
        from http.server import ThreadingHTTPServer

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), DashboardHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/health", headers={"Host": "127.0.0.1"})
            res = conn.getresponse()
            body = json.loads(res.read().decode("utf-8"))
            self.assertEqual(res.status, 200)
            self.assertIs(body.get("ready"), False)
            self.assertTrue(body.get("ok"))
            self.assertIn("apis", body)
            self.assertIn("/api/browse-file", body["apis"])
            conn.close()

            # POST without token → 403
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            payload = json.dumps({"pack": "x"}).encode("utf-8")
            conn.request(
                "POST",
                "/api/verify",
                body=payload,
                headers={
                    "Host": "127.0.0.1",
                    "Content-Type": "application/json",
                    "Content-Length": str(len(payload)),
                },
            )
            res = conn.getresponse()
            bad = json.loads(res.read().decode("utf-8"))
            self.assertEqual(res.status, 403)
            self.assertEqual(bad.get("error"), "bad token")
            self.assertIs(bad.get("ready"), False)
            conn.close()

            # Non-loopback Host → 403
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/health", headers={"Host": "evil.example"})
            res = conn.getresponse()
            host_body = json.loads(res.read().decode("utf-8"))
            self.assertEqual(res.status, 403)
            self.assertEqual(host_body.get("error"), "localhost only")
            conn.close()

            # POST with token reaches handler (verify will 400 on missing pack path)
            token = DashboardHandler.token
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            payload = json.dumps({"pack": ""}).encode("utf-8")
            conn.request(
                "POST",
                "/api/verify",
                body=payload,
                headers={
                    "Host": "127.0.0.1",
                    "Content-Type": "application/json",
                    "Content-Length": str(len(payload)),
                    "X-ProofPack-Token": token,
                },
            )
            res = conn.getresponse()
            tok = json.loads(res.read().decode("utf-8"))
            self.assertEqual(res.status, 400)
            self.assertIn("pack", (tok.get("error") or "").lower())
            conn.close()
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
