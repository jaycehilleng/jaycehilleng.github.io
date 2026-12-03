"""
Unit tests for SecureMCPProxy validation, RBAC, and parameter injection defense.
"""

import json
import unittest
from unittest.mock import MagicMock

from src.mcp_proxy.opa_client import PolicyDecision, PolicyEngineError
from src.mcp_proxy.proxy import SecureMCPProxy


class FakePolicy:
    """Stands in for the OPA sidecar: returns a fixed decision and records each input."""

    def __init__(self, decision=None, error=None):
        self.decision = decision or PolicyDecision(allow=True)
        self.error = error
        self.inputs = []

    def decide(self, policy_input):
        self.inputs.append(policy_input)
        if self.error:
            raise self.error
        return self.decision


class TestSecureMCPProxy(unittest.TestCase):
    def setUp(self):
        self.mock_validator = MagicMock()
        self.mock_validator.validate_token.return_value = True
        self.policy = FakePolicy()
        self.proxy = SecureMCPProxy(token_validator=self.mock_validator, policy_client=self.policy)
        self.valid_token = {
            "sub": "agent-service-account-01",
            "role": "principal_architect",
            "scp": "agent:read",
            "tid": "tenant-a",
            "cnf": {"jwk": {"kty": "EC"}},
        }

    def test_authorized_tool_execution(self):
        req = '{"jsonrpc": "2.0", "method": "read_telemetry", "params": {"cluster_id": "us-east-1"}, "id": 1}'
        res = self.proxy.handle_request(req, auth_token=self.valid_token)
        self.assertIn("result", res)
        self.assertEqual(res["result"]["status"], "success")

    def test_rbac_denial_unauthorized_role(self):
        unauthorized_token = {"sub": "guest-agent", "role": "viewer", "cnf": {}}
        req = '{"jsonrpc": "2.0", "method": "query_identity_graph", "id": 2}'
        res = self.proxy.handle_request(req, auth_token=unauthorized_token)
        self.assertIn("error", res)
        self.assertIn("unauthorized", res["error"]["message"])

    def test_malformed_json_recovery(self):
        req = '{"jsonrpc": "2.0", "method": "read_telemetry", bad_json'
        res = self.proxy.handle_request(req, auth_token=self.valid_token)
        self.assertIn("error", res)
        self.assertIn("Invalid JSON", res["error"]["message"])

    def test_unregistered_tool_rejection(self):
        req = '{"jsonrpc": "2.0", "method": "execute_arbitrary_code", "id": 3}'
        res = self.proxy.handle_request(req, auth_token=self.valid_token)
        self.assertIn("error", res)
        self.assertIn("Unauthorized or unknown tool", res["error"]["message"])

    def test_argument_injection_leading_dash(self):
        """Mitigates CWE-88 style CLI argument injection via flags."""
        req = (
            '{"jsonrpc": "2.0", "method": "read_telemetry", '
            '"params": {"resource_name": "--namespace=kube-system"}, "id": 4}'
        )
        res = self.proxy.handle_request(req, auth_token=self.valid_token)
        self.assertIn("error", res)
        self.assertIn("Dangerous parameter pattern detected", res["error"]["message"])

    def test_argument_injection_command_chaining_and_traversal(self):
        """Mitigates command substitution, shell metacharacters, and path traversal."""
        payloads = [
            '{"target": "cluster-1; cat /etc/passwd"}',
            '{"path": "../../var/run/secrets"}',
            '{"query": "data`whoami`"}',
        ]
        for p in payloads:
            req = f'{{"jsonrpc": "2.0", "method": "read_telemetry", "params": {p}, "id": 5}}'
            res = self.proxy.handle_request(req, auth_token=self.valid_token)
            self.assertIn("error", res)
            self.assertIn("Dangerous parameter pattern detected", res["error"]["message"])

    # --- OPA decision (issue #27) ---

    READ_REQ = '{"jsonrpc": "2.0", "method": "read_telemetry", "params": {"cluster_id": "us-east-1"}, "id": 6}'

    def test_policy_input_shape(self):
        self.proxy.handle_request(self.READ_REQ, auth_token=self.valid_token)
        self.assertEqual(
            self.policy.inputs[0],
            {
                "action": "tools/call",
                "tool_name": "read_telemetry",
                "tool_type": "read",
                "token": {
                    "sub": "agent-service-account-01",
                    "pop_valid": True,
                    "scopes": ["agent:read"],
                    "tenant_id": "tenant-a",
                },
            },
        )

    def test_cnf_jkt_binding_counts_as_pop_for_policy(self):
        token = {**self.valid_token, "cnf": {"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}}
        self.proxy.handle_request(self.READ_REQ, auth_token=token)
        self.assertIs(self.policy.inputs[0]["token"]["pop_valid"], True)

    def test_empty_cnf_is_not_pop_for_policy(self):
        token = {**self.valid_token, "cnf": {}}
        self.proxy.handle_request(self.READ_REQ, auth_token=token)
        self.assertIs(self.policy.inputs[0]["token"]["pop_valid"], False)

    def test_missing_tenants_are_left_out_of_policy_input(self):
        token = {k: v for k, v in self.valid_token.items() if k != "tid"}
        self.proxy.handle_request(self.READ_REQ, auth_token=token)
        sent = self.policy.inputs[0]
        self.assertNotIn("tenant_id", sent["token"])
        self.assertNotIn("target_tenant_id", sent)

    def test_policy_deny_blocks_with_reason(self):
        self.policy.decision = PolicyDecision(allow=False, reason="INSUFFICIENT_SCOPE_OR_TENANT_MISMATCH")
        res = self.proxy.handle_request(self.READ_REQ, auth_token=self.valid_token)
        self.assertIn("error", res)
        self.assertIn("INSUFFICIENT_SCOPE_OR_TENANT_MISMATCH", res["error"]["message"])

    def test_policy_engine_error_fails_closed_with_telemetry(self):
        self.policy.error = PolicyEngineError("OPA unreachable: URLError")
        with self.assertLogs("SecureMCPProxy", level="INFO") as logs:
            res = self.proxy.handle_request(self.READ_REQ, auth_token=self.valid_token)
        self.assertIn("Policy engine unavailable", res["error"]["message"])
        events = [json.loads(line.split(":", 2)[2]) for line in logs.output]
        self.assertEqual(events[0]["event_type"], "mcp_policy_engine_error")
        self.assertEqual(events[0]["status"], "FAIL_CLOSED")
        self.assertEqual(events[1]["status"], "BLOCKED")

    def test_no_policy_client_fails_closed(self):
        proxy = SecureMCPProxy(token_validator=self.mock_validator)
        res = proxy.handle_request(self.READ_REQ, auth_token=self.valid_token)
        self.assertIn("no policy decision point configured", res["error"]["message"])

    def test_policy_not_consulted_when_local_checks_block(self):
        req = '{"jsonrpc": "2.0", "method": "read_telemetry", "params": {"q": "a; ls"}, "id": 7}'
        self.proxy.handle_request(req, auth_token=self.valid_token)
        self.assertEqual(self.policy.inputs, [])


if __name__ == "__main__":
    unittest.main()
