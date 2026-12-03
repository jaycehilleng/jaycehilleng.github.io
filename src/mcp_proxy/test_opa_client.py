"""
Unit tests for OPAClient's fail-closed contract, against a local stand-in HTTP server.
The real OPA + real policy path is covered by test_opa_integration.py.
"""

import json
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from src.mcp_proxy.opa_client import OPAClient, PolicyEngineError


class _StubOPA(BaseHTTPRequestHandler):
    # Set per test: (status, body bytes, delay seconds)
    reply: tuple[int, bytes, float] = (200, b"{}", 0.0)
    last_path = ""
    last_body: dict = {}

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        type(self).last_path = self.path
        type(self).last_body = json.loads(self.rfile.read(length))
        status, body, delay = self.reply
        time.sleep(delay)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # keep test output quiet
        pass


class TestOPAClient(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _StubOPA)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _reply(self, status=200, body=None, delay=0.0):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        _StubOPA.reply = (status, raw, delay)

    def _client(self, timeout=0.5):
        return OPAClient(base_url=self.base_url, timeout_seconds=timeout)

    def test_allow_true_allows_and_sends_input(self):
        self._reply(body={"result": {"allow": True}})
        decision = self._client().decide({"action": "tools/call"})
        self.assertTrue(decision.allow)
        self.assertEqual(_StubOPA.last_path, "/v1/data/mcp/authz")
        self.assertEqual(_StubOPA.last_body, {"input": {"action": "tools/call"}})

    def test_allow_false_denies_with_reason(self):
        self._reply(body={"result": {"allow": False, "violation_reason": "INVALID_POP_TOKEN"}})
        decision = self._client().decide({})
        self.assertFalse(decision.allow)
        self.assertEqual(decision.reason, "INVALID_POP_TOKEN")

    def test_only_boolean_true_allows(self):
        for value in ("true", 1, None, [True], {"allow": True}):
            with self.subTest(value=value):
                self._reply(body={"result": {"allow": value}})
                self.assertFalse(self._client().decide({}).allow)

    def test_missing_allow_key_denies(self):
        self._reply(body={"result": {"violation_reason": "UNAUTHORIZED_ACTION"}})
        self.assertFalse(self._client().decide({}).allow)

    def test_undefined_policy_raises(self):
        # OPA answers {} when the policy path is not loaded.
        self._reply(body={})
        with self.assertRaises(PolicyEngineError):
            self._client().decide({})

    def test_non_object_result_raises(self):
        self._reply(body={"result": True})
        with self.assertRaises(PolicyEngineError):
            self._client().decide({})

    def test_malformed_json_raises(self):
        self._reply(body=b"<html>not json</html>")
        with self.assertRaises(PolicyEngineError):
            self._client().decide({})

    def test_http_error_raises(self):
        self._reply(status=500, body={"code": "internal_error"})
        with self.assertRaises(PolicyEngineError):
            self._client().decide({})

    def test_timeout_raises(self):
        self._reply(body={"result": {"allow": True}}, delay=0.5)
        with self.assertRaises(PolicyEngineError):
            self._client(timeout=0.1).decide({})

    def test_unreachable_raises(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            closed_port = s.getsockname()[1]
        client = OPAClient(base_url=f"http://127.0.0.1:{closed_port}", timeout_seconds=0.5)
        with self.assertRaises(PolicyEngineError):
            client.decide({})

    def test_non_http_scheme_rejected(self):
        with self.assertRaises(ValueError):
            OPAClient(base_url="file:///etc/passwd")


if __name__ == "__main__":
    unittest.main()
