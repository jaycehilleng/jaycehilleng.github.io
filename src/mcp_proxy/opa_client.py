"""
OPA sidecar client for SecureMCPProxy (issue #27).

Asks Open Policy Agent's REST Data API for an authorization decision:

    POST {base_url}/v1/data/{policy_path}   body: {"input": {...}}

and expects the package document back, e.g. {"result": {"allow": true, ...}}.

Fail-closed contract: anything other than a well-formed response from OPA raises
PolicyEngineError (unreachable, timeout, non-200, non-JSON, missing or malformed
"result"). The caller treats that as a deny. A decision allows only when
result["allow"] is the JSON boolean true; "true", 1 or a missing key all deny.

Standard library only, like the proxy.
"""

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol


class PolicyEngineError(Exception):
    """The policy engine could not return a usable decision. Callers must deny."""


@dataclass(frozen=True)
class PolicyDecision:
    allow: bool
    reason: str | None = None


class PolicyDecisionPoint(Protocol):
    """Anything that can answer an authorization question. OPAClient is the real one."""

    def decide(self, policy_input: dict[str, Any]) -> PolicyDecision: ...


class OPAClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8181",
        policy_path: str = "mcp/authz",
        timeout_seconds: float = 0.5,
    ):
        # Only http(s): urllib would otherwise also open file:// and other schemes.
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("OPA base_url must be an http:// or https:// URL")
        self.decision_url = f"{base_url.rstrip('/')}/v1/data/{policy_path.strip('/')}"
        self.timeout_seconds = timeout_seconds

    def decide(self, policy_input: dict[str, Any]) -> PolicyDecision:
        body = json.dumps({"input": policy_input}).encode("utf-8")
        request = urllib.request.Request(
            self.decision_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            # The URL scheme is restricted to http(s) in __init__.
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                if response.status != 200:
                    raise PolicyEngineError(f"OPA returned HTTP {response.status}")
                raw = response.read()
        except PolicyEngineError:
            raise
        except urllib.error.HTTPError as exc:
            raise PolicyEngineError(f"OPA returned HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise PolicyEngineError(f"OPA unreachable: {exc.__class__.__name__}") from exc

        try:
            document = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise PolicyEngineError("OPA response is not valid JSON") from exc

        # OPA omits "result" when the policy path is undefined (for example, policy not loaded).
        result = document.get("result") if isinstance(document, dict) else None
        if not isinstance(result, dict):
            raise PolicyEngineError("OPA response has no decision document")

        reason = result.get("violation_reason")
        return PolicyDecision(
            allow=result.get("allow") is True,
            reason=reason if isinstance(reason, str) else None,
        )
