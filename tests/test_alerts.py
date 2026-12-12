import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from driftguard import alerts
from driftguard.config import Config


class WebhookServer:
    """A local HTTP server that records POSTed JSON bodies."""

    def __init__(self, status=200):
        received = self.received = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers["Content-Length"])
                received.append((self.headers["Content-Type"], json.loads(self.rfile.read(length))))
                self.send_response(status)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/hook"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class AlertTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.d = self._tmp.name
        self.payload = alerts.build_payload("changes", "ALERT: 1 change(s)", {"added": ["/x"]})

    def tearDown(self):
        self._tmp.cleanup()

    def test_payload_fields(self):
        self.assertEqual(self.payload["tool"], "driftguard")
        self.assertEqual(self.payload["kind"], "changes")
        self.assertEqual(self.payload["details"], {"added": ["/x"]})
        self.assertTrue(self.payload["host"])
        self.assertTrue(self.payload["time"])

    def test_nothing_configured_does_nothing(self):
        self.assertEqual(alerts.send(Config(), self.payload, "text"), [])

    def test_log_file_appends(self):
        log = os.path.join(self.d, "dg.log")
        cfg = Config(log_file=log)
        alerts.send(cfg, self.payload, "first")
        alerts.send(cfg, self.payload, "second")
        with open(log) as fh:
            content = fh.read()
        self.assertEqual(content.count("--- "), 2)
        self.assertLess(content.index("first"), content.index("second"))

    def test_log_file_error_reported(self):
        cfg = Config(log_file=os.path.join(self.d, "no", "such", "dir", "log"))
        errors = alerts.send(cfg, self.payload, "x")
        self.assertTrue(errors[0].startswith("log_file:"))

    def test_webhook_posts_json(self):
        server = WebhookServer()
        try:
            errors = alerts.send(Config(webhook=server.url), self.payload, "ALERT text")
        finally:
            server.close()
        self.assertEqual(errors, [])
        ctype, body = server.received[0]
        self.assertEqual(ctype, "application/json")
        self.assertIn("ALERT text", body["text"])
        self.assertEqual(body["details"], {"added": ["/x"]})

    def test_webhook_http_error_reported(self):
        server = WebhookServer(status=500)
        try:
            errors = alerts.send(Config(webhook=server.url), self.payload, "x")
        finally:
            server.close()
        self.assertTrue(errors[0].startswith("webhook:"))

    def test_webhook_unreachable_reported(self):
        errors = alerts.send(Config(webhook="http://127.0.0.1:1/x"), self.payload, "x")
        self.assertTrue(errors[0].startswith("webhook:"))

    def test_command_gets_json_on_stdin(self):
        out = os.path.join(self.d, "out.json")
        cmd = f'{sys.executable} -c "import sys; open(sys.argv[1], \'w\').write(sys.stdin.read())" {out}'
        self.assertEqual(alerts.send(Config(command=cmd), self.payload, "x"), [])
        with open(out) as fh:
            self.assertEqual(json.load(fh)["kind"], "changes")

    def test_command_failure_reported(self):
        errors = alerts.send(Config(command="exit 7"), self.payload, "x")
        self.assertTrue(errors[0].startswith("command:"))

    def test_syslog_one_message_per_line(self):
        fake = mock.MagicMock()
        with mock.patch.dict(sys.modules, {"syslog": fake}):
            alerts.send(Config(syslog=True), self.payload, "line1\nline2")
        self.assertEqual(fake.syslog.call_count, 2)
        fake.openlog.assert_called_once()

    def test_one_failing_channel_does_not_stop_others(self):
        log = os.path.join(self.d, "dg.log")
        errors = alerts.send(Config(command="exit 1", log_file=log), self.payload, "x")
        self.assertEqual(len(errors), 1)
        self.assertTrue(os.path.exists(log))


if __name__ == "__main__":
    unittest.main()
