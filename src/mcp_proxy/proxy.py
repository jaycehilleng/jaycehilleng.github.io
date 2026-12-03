"""
Secure MCP Proxy with Input Hardening, Argument Sanitization, and Structured Telemetry.
Zero external dependencies (uses standard library: json, re, logging, time, urllib).

Every tool call ends with an authorization decision from an OPA sidecar
(src/identity/policies/mcp_tool_policy.rego). The proxy fails closed: no policy
client, OPA unreachable, timeout, malformed response or anything but allow == true
means the call is blocked.
"""

import json
import logging
import re
import time
from typing import Any

from src.mcp_proxy.opa_client import PolicyDecisionPoint, PolicyEngineError

logger = logging.getLogger("SecureMCPProxy")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("%(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class SecurityPolicyViolation(Exception):
    """Raised when an incoming MCP request violates security or policy constraints."""

    pass


class SecureMCPProxy:
    DANGEROUS_PATTERNS = [
        re.compile(r"[\x00\r\n]"),  # Null bytes & CRLF injection
        re.compile(r"[;&|`$><]"),  # Command chaining / shell execution
        re.compile(r"\.\./|\.\.\\"),  # Path traversal
        re.compile(r"^-{1,2}[a-zA-Z0-9]"),  # Leading dash argument flags (CWE-88 argument injection)
    ]

    # tool_type is sent to OPA, which applies the read or write rule in the policy.
    ALLOWED_TOOLS: dict[str, dict[str, Any]] = {
        "read_telemetry": {"allowed_roles": ["appsec_auditor", "principal_architect"], "tool_type": "read"},
        "query_identity_graph": {"allowed_roles": ["principal_architect"], "tool_type": "read"},
    }

    def __init__(
        self,
        token_validator=None,
        policy_client: PolicyDecisionPoint | None = None,
        tool_registry: dict[str, dict[str, Any]] | None = None,
    ):
        self.token_validator = token_validator
        self.policy_client = policy_client
        self.tools = tool_registry if tool_registry is not None else self.ALLOWED_TOOLS

    def _emit_telemetry(
        self,
        event_type: str,
        tool_name: str | None,
        status: str,
        caller_id: str,
        latency_ms: float,
        details: str | None = None,
    ):
        """Emits structured JSON telemetry compatible with Datadog & SIEM ingestion."""
        telemetry_event = {
            "timestamp": time.time(),
            "event_type": event_type,
            "tool_name": tool_name,
            "status": status,
            "caller_id": caller_id,
            "latency_ms": round(latency_ms, 3),
            "details": details,
        }
        logger.info(json.dumps(telemetry_event))

    def _validate_arguments(self, params: Any) -> None:
        """Recursively scans JSON-RPC parameters for injection vectors."""
        if isinstance(params, str):
            for pattern in self.DANGEROUS_PATTERNS:
                if pattern.search(params):
                    raise SecurityPolicyViolation(f"Dangerous parameter pattern detected: {params[:30]!r}")
        elif isinstance(params, dict):
            for key, value in params.items():
                self._validate_arguments(key)
                self._validate_arguments(value)
        elif isinstance(params, list):
            for item in params:
                self._validate_arguments(item)

    @staticmethod
    def _scopes(claims: dict[str, Any]) -> list[str]:
        """Entra-style space-delimited "scp" string, or a list in "scp"/"scopes"."""
        raw = claims.get("scp", claims.get("scopes", []))
        if isinstance(raw, str):
            return raw.split()
        if isinstance(raw, list):
            return [s for s in raw if isinstance(s, str)]
        return []

    def _build_policy_input(self, tool_name: str, params: Any, claims: dict[str, Any]) -> dict[str, Any]:
        """Shapes the OPA input document that mcp_tool_policy.rego expects."""
        cnf = claims.get("cnf")
        token: dict[str, Any] = {
            "sub": claims.get("sub") if isinstance(claims.get("sub"), str) else "",
            # Key binding present on validated claims: cnf.jwk (RFC 7800) or cnf.jkt
            # (RFC 9449). The per-request DPoP proof is checked by
            # PoPTokenValidator.validate_dpop_request at the HTTP layer, which has the
            # method and URL this JSON-RPC handler does not see.
            "pop_valid": isinstance(cnf, dict) and bool(cnf.get("jwk") or cnf.get("jkt")),
            "scopes": self._scopes(claims),
        }
        tenant_id = claims.get("tid", claims.get("tenant_id"))
        policy_input: dict[str, Any] = {
            "action": "tools/call",
            "tool_name": tool_name,
            "tool_type": self.tools[tool_name].get("tool_type"),
            "token": token,
        }
        target_tenant_id = params.get("target_tenant_id") if isinstance(params, dict) else None
        # Tenant fields are left out unless they are non-empty strings, so a missing
        # value on both sides can never satisfy the policy's tenant-match rule.
        if isinstance(tenant_id, str) and tenant_id:
            token["tenant_id"] = tenant_id
        if isinstance(target_tenant_id, str) and target_tenant_id:
            policy_input["target_tenant_id"] = target_tenant_id
        return policy_input

    def _authorize_with_policy(self, policy_input: dict[str, Any], caller_id: str, start_time: float) -> None:
        """Asks the policy engine; raises SecurityPolicyViolation unless it explicitly allows."""
        tool_name = policy_input["tool_name"]
        if self.policy_client is None:
            self._emit_telemetry(
                "mcp_policy_engine_error",
                tool_name,
                "FAIL_CLOSED",
                caller_id,
                (time.time() - start_time) * 1000,
                details="No policy decision point configured",
            )
            raise SecurityPolicyViolation("Policy engine unavailable: no policy decision point configured")
        try:
            decision = self.policy_client.decide(policy_input)
        except PolicyEngineError as exc:
            self._emit_telemetry(
                "mcp_policy_engine_error",
                tool_name,
                "FAIL_CLOSED",
                caller_id,
                (time.time() - start_time) * 1000,
                details=str(exc),
            )
            raise SecurityPolicyViolation(f"Policy engine unavailable: {exc}") from exc
        if decision.allow is not True:
            raise SecurityPolicyViolation(f"Policy denied tool '{tool_name}': {decision.reason or 'NOT_ALLOWED'}")

    def handle_request(self, raw_json_rpc: str, auth_token: str | dict[str, Any] | None = None) -> dict[str, Any]:
        start_time = time.time()
        caller_id = auth_token.get("sub", "anonymous") if isinstance(auth_token, dict) else "anonymous"
        tool_name = None
        payload = None

        try:
            try:
                payload = json.loads(raw_json_rpc)
            except (json.JSONDecodeError, TypeError) as exc:
                raise SecurityPolicyViolation(f"Invalid JSON payload: {exc!s}") from exc

            if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
                raise SecurityPolicyViolation("Malformed JSON-RPC 2.0 structure")

            tool_name = payload.get("method")
            req_id = payload.get("id")
            params = payload.get("params", {})

            # 1. Identity & Scope Validation
            if not auth_token or not self.token_validator:
                raise SecurityPolicyViolation("Missing or unverified authentication token")

            try:
                claims = self.token_validator.validate_token(auth_token)
            except Exception as exc:  # validator errors are policy blocks, never crashes
                raise SecurityPolicyViolation(f"Token validation failed: {exc}") from exc
            if not claims:
                raise SecurityPolicyViolation("Token failed signature/TTL/claims validation")
            if not isinstance(claims, dict):
                claims = auth_token if isinstance(auth_token, dict) else {}
            caller_id = claims.get("sub", caller_id)

            # 2. RBAC Policy Evaluation
            if not isinstance(tool_name, str) or tool_name not in self.tools:
                raise SecurityPolicyViolation(f"Unauthorized or unknown tool: {tool_name}")

            caller_role = claims.get("role")
            if caller_role not in self.tools[tool_name]["allowed_roles"]:
                raise SecurityPolicyViolation(f"Caller role '{caller_role}' unauthorized for tool '{tool_name}'")

            # 3. Argument Injection & Parameter Sanitization
            self._validate_arguments(params)

            # 4. Policy decision from the OPA sidecar (fails closed)
            self._authorize_with_policy(self._build_policy_input(tool_name, params, claims), caller_id, start_time)

            # Request Passed All Trust Boundaries
            latency_ms = (time.time() - start_time) * 1000
            self._emit_telemetry("mcp_tool_execution", tool_name, "ALLOWED", caller_id, latency_ms)

            return {"jsonrpc": "2.0", "result": {"status": "success", "executed_tool": tool_name}, "id": req_id}

        except SecurityPolicyViolation as e:
            latency_ms = (time.time() - start_time) * 1000
            self._emit_telemetry("mcp_security_block", tool_name, "BLOCKED", caller_id, latency_ms, details=str(e))
            return {
                "jsonrpc": "2.0",
                "error": {"code": -32000, "message": str(e)},
                "id": payload.get("id") if isinstance(payload, dict) else None,
            }
