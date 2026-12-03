"""
Integration tests: SecureMCPProxy + real PoPTokenValidator + a real OPA server
running src/identity/policies/mcp_tool_policy.rego. No mocks on the decision path.

Needs OPA_URL (CI starts the OPA container and sets it). Without it these tests are
skipped locally; with REQUIRE_OPA=1 (set in CI) a missing OPA_URL fails instead.
"""

import json
import os
import time
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from src.identity.token_validator import PoPTokenValidator
from src.mcp_proxy.opa_client import OPAClient
from src.mcp_proxy.proxy import SecureMCPProxy

AUDIENCE = "https://mcp.internal.identity"
OPA_URL = os.environ.get("OPA_URL")

if not OPA_URL and os.environ.get("REQUIRE_OPA") == "1":
    raise RuntimeError("REQUIRE_OPA=1 but OPA_URL is not set")

# A write tool exists only in this test registry; the shipped registry has read tools only.
TOOLS = {
    "read_telemetry": {"allowed_roles": ["principal_architect"], "tool_type": "read"},
    "rotate_agent_credential": {"allowed_roles": ["principal_architect"], "tool_type": "write"},
}


def _request(method, params):
    return json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1})


@unittest.skipUnless(OPA_URL, "OPA_URL not set; start OPA to run the real policy path")
class TestProxyWithRealOPA(unittest.TestCase):
    def setUp(self):
        assert OPA_URL is not None
        self.signing_key = ec.generate_private_key(ec.SECP256R1())
        validator = PoPTokenValidator(
            expected_audience=AUDIENCE,
            public_key=self.signing_key.public_key(),
            algorithms=["ES256"],
            default_scope="agent:read",
        )
        self.proxy = SecureMCPProxy(
            token_validator=validator,
            policy_client=OPAClient(base_url=OPA_URL, timeout_seconds=2.0),
            tool_registry=TOOLS,
        )

    def _token(self, scp, tid="tenant-a"):
        now = int(time.time())
        claims = {
            "sub": "agent-service-account-01",
            "aud": AUDIENCE,
            "role": "principal_architect",
            "scp": scp,
            "tid": tid,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "cnf": {"jwk": {"kty": "EC", "crv": "P-256"}},
        }
        return jwt.encode(claims, self.signing_key, algorithm="ES256")

    def test_read_with_agent_read_scope_is_allowed(self):
        res = self.proxy.handle_request(
            _request("read_telemetry", {"cluster_id": "us-east-1"}), auth_token=self._token("agent:read")
        )
        self.assertEqual(res.get("result", {}).get("status"), "success", res)

    def test_write_without_elevated_scope_is_denied(self):
        res = self.proxy.handle_request(
            _request("rotate_agent_credential", {"target_tenant_id": "tenant-a"}),
            auth_token=self._token("agent:read"),
        )
        self.assertIn("INSUFFICIENT_SCOPE_OR_TENANT_MISMATCH", res["error"]["message"])

    def test_cross_tenant_write_is_denied(self):
        res = self.proxy.handle_request(
            _request("rotate_agent_credential", {"target_tenant_id": "tenant-b"}),
            auth_token=self._token("agent:read sec:admin", tid="tenant-a"),
        )
        self.assertIn("INSUFFICIENT_SCOPE_OR_TENANT_MISMATCH", res["error"]["message"])

    def test_same_tenant_write_with_elevated_scope_is_allowed(self):
        # Positive control: shows the two denials above come from the policy rules, not a broken setup.
        res = self.proxy.handle_request(
            _request("rotate_agent_credential", {"target_tenant_id": "tenant-a"}),
            auth_token=self._token("agent:read sec:admin", tid="tenant-a"),
        )
        self.assertEqual(res.get("result", {}).get("status"), "success", res)

    def test_write_without_target_tenant_is_denied(self):
        res = self.proxy.handle_request(
            _request("rotate_agent_credential", {}), auth_token=self._token("agent:read sec:admin")
        )
        self.assertIn("error", res)


if __name__ == "__main__":
    unittest.main()
