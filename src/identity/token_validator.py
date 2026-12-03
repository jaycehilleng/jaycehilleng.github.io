"""
Non-Human Identity (NHI) Proof-of-Possession (PoP) Token Validator
Validates short-lived OAuth 2.0 JWTs, cnf confirmation claims, agent execution scopes,
and per-request DPoP proofs (RFC 9449).

Entry points:
  * validate_token(token)          -- used by SecureMCPProxy. Accepts either a raw JWT
                                      (signature verified with the configured public key)
                                      or a claims dict that an upstream gateway (e.g. APIM
                                      validate-jwt) has already signature-verified.
  * validate_token_claims(...)     -- claims-level policy checks (TTL, audience, cnf, scope).
  * validate_dpop_request(...)     -- verifies a raw access token AND the DPoP proof sent
                                      with the HTTP request, so a stolen token is useless
                                      without the private key it is bound to.
  * verify_dpop_proof(...)         -- the RFC 9449 section 4.3 proof checks on their own.

Out of scope: server-issued nonces (DPoP-Nonce), token issuance and key storage.
"""

import base64
import hashlib
import hmac
import json
import threading
import time
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import urlsplit

try:
    import jwt  # PyJWT
except ImportError:  # pragma: no cover - only hit when PyJWT is not installed
    jwt = None


class TokenValidationError(Exception):
    """Custom exception raised when JWT validation fails."""

    pass


# Asymmetric algorithms only (RFC 9449 section 4.3, check 5): a DPoP proof is signed by
# the client's private key and verified with the public key in its header, so HMAC
# ("HS*") and "none" can never be valid.
DPOP_SUPPORTED_ALGORITHMS = frozenset(
    {"ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "EdDSA"}
)

# JWK members that only a private (or symmetric) key carries (RFC 7517 / RFC 7518 section 6).
_PRIVATE_JWK_MEMBERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})

# Members that define a key's RFC 7638 thumbprint, per key type.
_THUMBPRINT_MEMBERS = {
    "EC": ("crv", "kty", "x", "y"),
    "RSA": ("e", "kty", "n"),
    "OKP": ("crv", "kty", "x"),
}

_DEFAULT_PORTS = {"http": 80, "https": 443}
_MAX_JTI_LENGTH = 256


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def jwk_thumbprint(jwk_dict: dict[str, Any]) -> str:
    """RFC 7638 JWK SHA-256 thumbprint, the value carried in cnf.jkt (RFC 9449 section 6.1)."""
    kty = jwk_dict.get("kty")
    members = _THUMBPRINT_MEMBERS.get(kty) if isinstance(kty, str) else None
    if members is None:
        raise TokenValidationError("DPoP Proof Error: Unsupported or missing JWK key type.")
    required = {}
    for name in members:
        value = jwk_dict.get(name)
        if not isinstance(value, str) or not value:
            raise TokenValidationError(f"DPoP Proof Error: JWK is missing required member '{name}'.")
        required[name] = value
    canonical = json.dumps(required, sort_keys=True, separators=(",", ":"))
    return _b64url(hashlib.sha256(canonical.encode("utf-8")).digest())


def access_token_hash(access_token: str) -> str:
    """The DPoP "ath" value: base64url(SHA-256(ASCII access token)) (RFC 9449 section 4.2)."""
    try:
        encoded = access_token.encode("ascii")
    except UnicodeEncodeError as exc:
        raise TokenValidationError("DPoP Proof Error: Access token is not ASCII.") from exc
    return _b64url(hashlib.sha256(encoded).digest())


def normalize_htu(uri: str) -> str:
    """
    HTTP target URI without query and fragment, with scheme and host lowercased and a
    default port removed (RFC 9449 section 4.3, check 9; RFC 3986 sections 6.2.2-6.2.3).
    """
    try:
        parts = urlsplit(uri)
        port = parts.port
    except ValueError as exc:
        raise TokenValidationError("DPoP Proof Error: Malformed htu URI.") from exc
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in _DEFAULT_PORTS or not host:
        raise TokenValidationError("DPoP Proof Error: htu must be an absolute http(s) URI.")
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    netloc = host if port in (None, _DEFAULT_PORTS[scheme]) else f"{host}:{port}"
    return f"{scheme}://{netloc}{parts.path or '/'}"


class _JtiReplayCache:
    """Remembers accepted proof jti values until they expire. Thread-safe."""

    def __init__(self, ttl_seconds: float, clock: Callable[[], float]):
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def check_and_add(self, jti: str) -> bool:
        """Returns False if jti was already used inside the TTL; otherwise records it."""
        now = self.clock()
        with self._lock:
            for key in [k for k, expiry in self._seen.items() if expiry <= now]:
                del self._seen[key]
            if jti in self._seen:
                return False
            self._seen[jti] = now + self.ttl_seconds
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)


class PoPTokenValidator:
    def __init__(
        self,
        expected_audience: str,
        max_ttl_seconds: int = 900,
        public_key: Any | None = None,
        algorithms: Sequence[str] = ("ES256",),
        default_scope: str | None = None,
        dpop_algorithms: Sequence[str] = ("ES256",),
        dpop_iat_window_seconds: int = 60,
        dpop_clock_skew_seconds: int = 5,
        clock: Callable[[], float] = time.time,
    ):
        self.expected_audience = expected_audience
        self.max_ttl_seconds = max_ttl_seconds  # Default 15 minutes max TTL
        self.public_key = public_key
        self.algorithms = list(algorithms)
        self.default_scope = default_scope

        unsupported = [alg for alg in dpop_algorithms if alg not in DPOP_SUPPORTED_ALGORITHMS]
        if unsupported or not dpop_algorithms:
            raise ValueError(f"DPoP algorithms must be asymmetric and supported; rejected: {unsupported}")
        self.dpop_algorithms = list(dpop_algorithms)
        self.dpop_iat_window_seconds = dpop_iat_window_seconds
        self.dpop_clock_skew_seconds = dpop_clock_skew_seconds
        self.clock = clock
        # A jti only needs remembering while its iat would still pass the window check;
        # after that the iat check rejects the replay on its own.
        self._jti_cache = _JtiReplayCache(dpop_iat_window_seconds + dpop_clock_skew_seconds, clock)

    def verify_jwt(self, token: str) -> dict[str, Any]:
        """Verifies the JWT signature, audience, exp and nbf, and returns its claims."""
        if jwt is None:
            raise TokenValidationError("PyJWT is required to verify signed tokens.")
        if self.public_key is None:
            raise TokenValidationError("No public key configured for signature verification.")
        try:
            return jwt.decode(
                token,
                key=self.public_key,
                algorithms=self.algorithms,  # explicit allow-list; rejects alg=none and alg confusion
                audience=self.expected_audience,
                options={"require": ["exp", "iat", "nbf", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise TokenValidationError(
                f"Token Security Error: Signature or claim verification failed ({exc.__class__.__name__})."
            ) from exc

    def validate_token(self, token: str | dict[str, Any], required_scope: str | None = None) -> dict[str, Any]:
        """
        Proxy-facing entry point. Returns the validated claims, or raises TokenValidationError.
        A str is treated as a raw JWT and signature-verified; a dict is treated as
        gateway-verified claims and receives claims-level checks only.
        """
        if isinstance(token, str):
            claims = self.verify_jwt(token)
        elif isinstance(token, dict):
            claims = token
        else:
            raise TokenValidationError("Token Security Error: Unsupported token type.")

        self.validate_token_claims(claims, required_scope or self.default_scope)
        return claims

    def validate_dpop_request(
        self,
        access_token: str,
        dpop_proof: str,
        http_method: str,
        http_uri: str,
        required_scope: str | None = None,
    ) -> dict[str, Any]:
        """
        Verifies a DPoP-bound request: the raw access token first (signature and claims),
        then the DPoP proof against this request and that token. Returns the token claims.
        """
        if not isinstance(access_token, str) or not access_token:
            raise TokenValidationError("DPoP Proof Error: A raw access token is required to check 'ath'.")
        claims = self.validate_token(access_token, required_scope)
        self.verify_dpop_proof(
            dpop_proof,
            access_token=access_token,
            token_claims=claims,
            http_method=http_method,
            http_uri=http_uri,
        )
        return claims

    def verify_dpop_proof(
        self,
        dpop_proof: str,
        *,
        access_token: str,
        token_claims: dict[str, Any],
        http_method: str,
        http_uri: str,
    ) -> dict[str, Any]:
        """
        RFC 9449 section 4.3 proof checks (nonce excluded). Returns the proof claims.
        The jti is recorded only after every other check passes, so rejected proofs
        never fill the replay cache.
        """
        if jwt is None:
            raise TokenValidationError("PyJWT is required to verify DPoP proofs.")
        if not isinstance(dpop_proof, str) or not dpop_proof:
            raise TokenValidationError("DPoP Proof Error: Missing DPoP proof.")

        # Header: typ, alg, jwk (checks 2-5, 7)
        try:
            header = jwt.get_unverified_header(dpop_proof)
        except jwt.PyJWTError as exc:
            raise TokenValidationError("DPoP Proof Error: Proof is not a well-formed JWS.") from exc
        if header.get("typ") != "dpop+jwt":
            raise TokenValidationError("DPoP Proof Error: typ must be 'dpop+jwt'.")
        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in self.dpop_algorithms:
            raise TokenValidationError(f"DPoP Proof Error: Algorithm '{alg}' is not allowed.")
        proof_jwk = header.get("jwk")
        if not isinstance(proof_jwk, dict):
            raise TokenValidationError("DPoP Proof Error: Proof header must embed a public 'jwk'.")
        if _PRIVATE_JWK_MEMBERS.intersection(proof_jwk):
            raise TokenValidationError("DPoP Proof Error: Embedded jwk must not contain private key material.")

        # Signature with the embedded key (check 6). PyJWT's time checks are off because
        # iat is checked below against this validator's own clock and window.
        try:
            public_key = jwt.PyJWK(proof_jwk, algorithm=alg).key
            proof = jwt.decode(
                dpop_proof,
                key=public_key,
                algorithms=[alg],
                options={"verify_aud": False, "verify_exp": False, "verify_iat": False, "verify_nbf": False},
            )
        except (jwt.PyJWTError, ValueError, TypeError) as exc:
            raise TokenValidationError(
                f"DPoP Proof Error: Signature verification failed ({exc.__class__.__name__})."
            ) from exc

        for name in ("jti", "htm", "htu", "iat", "ath"):
            if name not in proof:
                raise TokenValidationError(f"DPoP Proof Error: Missing required claim '{name}'.")

        # htm and htu bind the proof to this request (checks 8-9)
        if not isinstance(proof["htm"], str) or proof["htm"] != http_method:
            raise TokenValidationError("DPoP Proof Error: htm does not match the request method.")
        if not isinstance(proof["htu"], str) or normalize_htu(proof["htu"]) != normalize_htu(http_uri):
            raise TokenValidationError("DPoP Proof Error: htu does not match the request URI.")

        # iat inside a bounded window (check 11)
        iat = proof["iat"]
        if isinstance(iat, bool) or not isinstance(iat, int | float):
            raise TokenValidationError("DPoP Proof Error: iat must be a number.")
        now = self.clock()
        if iat > now + self.dpop_clock_skew_seconds:
            raise TokenValidationError("DPoP Proof Error: iat is in the future.")
        if now - iat > self.dpop_iat_window_seconds:
            raise TokenValidationError("DPoP Proof Error: Proof is stale (iat outside the allowed window).")

        # ath binds the proof to this access token (check 12)
        ath = proof["ath"]
        if not isinstance(ath, str) or not hmac.compare_digest(ath, access_token_hash(access_token)):
            raise TokenValidationError("DPoP Proof Error: ath does not match the access token.")

        # The proof key must be the key the token is bound to (RFC 9449 section 6.1)
        self._check_key_binding(token_claims, jwk_thumbprint(proof_jwk))

        # Replay (jti), last so that only fully valid proofs are recorded
        jti = proof["jti"]
        if not isinstance(jti, str) or not jti or len(jti) > _MAX_JTI_LENGTH:
            raise TokenValidationError("DPoP Proof Error: jti must be a non-empty string.")
        if not self._jti_cache.check_and_add(jti):
            raise TokenValidationError("DPoP Proof Error: Replayed proof (jti already used).")

        return proof

    @staticmethod
    def _check_key_binding(token_claims: dict[str, Any], proof_thumbprint: str) -> None:
        """Proof key thumbprint must equal cnf.jkt (or the thumbprint of cnf.jwk)."""
        cnf = token_claims.get("cnf")
        if not isinstance(cnf, dict):
            raise TokenValidationError("DPoP Proof Error: Access token has no cnf key binding.")
        jkt = cnf.get("jkt")
        if jkt is None and isinstance(cnf.get("jwk"), dict):
            jkt = jwk_thumbprint(cnf["jwk"])
        if not isinstance(jkt, str) or not hmac.compare_digest(jkt, proof_thumbprint):
            raise TokenValidationError("DPoP Proof Error: Proof key does not match the token's cnf binding.")

    def validate_token_claims(self, claims: dict[str, Any], required_scope: str | None) -> bool:
        """
        Validates JWT claims against Zero-Trust Non-Human Identity standards.
        """
        now = int(time.time())

        # 1. Expiration & NBF Checks
        exp = claims.get("exp", 0)
        nbf = claims.get("nbf", 0)
        iat = claims.get("iat", 0)

        if now >= exp:
            raise TokenValidationError("Token Security Error: Token has expired.")

        if now < nbf:
            raise TokenValidationError("Token Security Error: Token not active yet (nbf violation).")

        # 2. Maximum TTL Enforcement (15 Minutes)
        if (exp - iat) > self.max_ttl_seconds:
            raise TokenValidationError(
                f"Token Security Error: TTL exceeds maximum allowed lifespan of {self.max_ttl_seconds} seconds."
            )

        # 3. Audience Validation
        aud = claims.get("aud")
        if aud != self.expected_audience:
            raise TokenValidationError(
                f"Token Security Error: Invalid audience '{aud}'. Expected '{self.expected_audience}'."
            )

        # 4. Proof-of-Possession (cnf) Key-Binding Claim Check (RFC 7800 jwk, or RFC 9449 jkt)
        cnf = claims.get("cnf")
        if not isinstance(cnf, dict) or not (cnf.get("jwk") or cnf.get("jkt")):
            raise TokenValidationError(
                "Token Security Error: Missing required Proof-of-Possession (cnf) confirmation claim."
            )

        # 5. Fine-Grained Scope Verification
        if required_scope:
            scopes = claims.get("scp", "").split()
            if required_scope not in scopes:
                raise TokenValidationError(
                    f"Token Security Error: Missing required scope '{required_scope}'. Granted: {scopes}"
                )

        return True
