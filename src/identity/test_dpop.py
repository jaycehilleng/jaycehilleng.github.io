"""
Unit tests for per-request DPoP proof verification (RFC 9449) in PoPTokenValidator.

Every proof here is a real JWS: the client key signs it, and the access token is a
real ES256 JWT bound to that key via cnf.jkt. Each negative test changes exactly one
thing from a known-good request.
"""

import time
import unittest
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from jwt.algorithms import ECAlgorithm, OKPAlgorithm

from src.identity.token_validator import (
    PoPTokenValidator,
    TokenValidationError,
    access_token_hash,
    jwk_thumbprint,
    normalize_htu,
)

AUDIENCE = "https://mcp.internal.identity"
METHOD = "POST"
URI = "https://mcp.internal.identity/mcp/tools/call"


class FakeClock:
    def __init__(self, now: float):
        self.now = now

    def __call__(self) -> float:
        return self.now


def _public_jwk(private_key) -> dict:
    return ECAlgorithm.to_jwk(private_key.public_key(), as_dict=True)


class TestRfcVectors(unittest.TestCase):
    """Known-answer values from RFC 9449 so the hashing is checked independently of our own code."""

    def test_jwk_thumbprint_matches_rfc9449_example(self):
        jwk = {
            "kty": "EC",
            "x": "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
            "y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
            "crv": "P-256",
        }
        self.assertEqual(jwk_thumbprint(jwk), "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")

    def test_ath_matches_rfc9449_example(self):
        self.assertEqual(
            access_token_hash("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"),
            "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo",
        )

    def test_htu_normalization(self):
        self.assertEqual(normalize_htu("HTTPS://MCP.Internal.Identity:443/a?x=1#f"), "https://mcp.internal.identity/a")
        self.assertEqual(normalize_htu("http://h:8080"), "http://h:8080/")
        with self.assertRaises(TokenValidationError):
            normalize_htu("/relative/path")
        with self.assertRaises(TokenValidationError):
            normalize_htu("ftp://h/x")


class TestDPoPProof(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock(time.time())
        self.issuer_key = ec.generate_private_key(ec.SECP256R1())
        self.client_key = ec.generate_private_key(ec.SECP256R1())
        self.client_jwk = _public_jwk(self.client_key)
        self.validator = PoPTokenValidator(
            expected_audience=AUDIENCE,
            public_key=self.issuer_key.public_key(),
            algorithms=["ES256"],
            default_scope="agent:read",
            clock=self.clock,
        )
        self.access_token = self._access_token()

    # --- builders -----------------------------------------------------------------

    def _access_token(self, cnf=None):
        now = int(time.time())
        claims = {
            "sub": "agent-service-account-01",
            "aud": AUDIENCE,
            "scp": "agent:read",
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "cnf": cnf if cnf is not None else {"jkt": jwk_thumbprint(self.client_jwk)},
        }
        return jwt.encode(claims, self.issuer_key, algorithm="ES256")

    def _proof(self, key=None, jwk=None, headers=None, omit=(), alg="ES256", **claims):
        body = {
            "jti": str(uuid.uuid4()),
            "htm": METHOD,
            "htu": URI,
            "iat": int(self.clock.now),
            "ath": access_token_hash(self.access_token),
        }
        body.update(claims)
        for name in omit:
            body.pop(name)
        header = {"typ": "dpop+jwt", "jwk": jwk if jwk is not None else self.client_jwk}
        header.update(headers or {})
        return jwt.encode(body, key or self.client_key, algorithm=alg, headers=header)

    def _check(self, proof, method=METHOD, uri=URI, access_token=None):
        return self.validator.validate_dpop_request(access_token or self.access_token, proof, method, uri)

    def assertRejected(self, proof, message, **kwargs):
        with self.assertRaises(TokenValidationError) as ctx:
            self._check(proof, **kwargs)
        self.assertIn(message, str(ctx.exception))

    # --- happy path ---------------------------------------------------------------

    def test_valid_proof_is_accepted(self):
        claims = self._check(self._proof())
        self.assertEqual(claims["sub"], "agent-service-account-01")

    def test_htu_with_query_and_case_differences_is_accepted(self):
        self._check(self._proof(htu="HTTPS://MCP.INTERNAL.IDENTITY:443/mcp/tools/call"), uri=URI + "?trace=1")

    def test_legacy_cnf_jwk_binding_is_accepted(self):
        self.access_token = self._access_token(cnf={"jwk": self.client_jwk})
        self._check(self._proof())

    def test_eddsa_proof_when_allowed(self):
        validator = PoPTokenValidator(
            expected_audience=AUDIENCE,
            public_key=self.issuer_key.public_key(),
            dpop_algorithms=["EdDSA"],
            clock=self.clock,
        )
        key = ed25519.Ed25519PrivateKey.generate()
        jwk = OKPAlgorithm.to_jwk(key.public_key(), as_dict=True)
        self.access_token = self._access_token(cnf={"jkt": jwk_thumbprint(jwk)})
        proof = self._proof(key=key, jwk=jwk, alg="EdDSA")
        validator.validate_dpop_request(self.access_token, proof, METHOD, URI)

    # --- header checks: typ, alg, jwk, signature -----------------------------------

    def test_wrong_typ_is_rejected(self):
        self.assertRejected(self._proof(headers={"typ": "JWT"}), "typ must be 'dpop+jwt'")

    def test_disallowed_alg_is_rejected(self):
        key = ec.generate_private_key(ec.SECP384R1())
        self.assertRejected(self._proof(key=key, jwk=_public_jwk(key), alg="ES384"), "not allowed")

    def test_hmac_alg_is_rejected(self):
        proof = jwt.encode(
            {"jti": "x", "htm": METHOD, "htu": URI, "iat": int(self.clock.now), "ath": "x"},
            "shared-secret-that-is-at-least-32-bytes-long",
            algorithm="HS256",
            headers={"typ": "dpop+jwt", "jwk": self.client_jwk},
        )
        self.assertRejected(proof, "not allowed")

    def test_symmetric_dpop_algorithms_cannot_be_configured(self):
        with self.assertRaises(ValueError):
            PoPTokenValidator(expected_audience=AUDIENCE, dpop_algorithms=["HS256"])
        with self.assertRaises(ValueError):
            PoPTokenValidator(expected_audience=AUDIENCE, dpop_algorithms=["none"])

    def test_missing_jwk_is_rejected(self):
        proof = jwt.encode(
            {"jti": "x", "htm": METHOD, "htu": URI, "iat": int(self.clock.now)},
            self.client_key,
            algorithm="ES256",
            headers={"typ": "dpop+jwt"},
        )
        self.assertRejected(proof, "must embed a public 'jwk'")

    def test_private_key_in_jwk_is_rejected(self):
        private_jwk = ECAlgorithm.to_jwk(self.client_key, as_dict=True)
        self.assertRejected(self._proof(jwk=private_jwk), "must not contain private key material")

    def test_signature_by_other_key_than_embedded_jwk_is_rejected(self):
        other = ec.generate_private_key(ec.SECP256R1())
        self.assertRejected(self._proof(key=other), "Signature verification failed")

    def test_malformed_proof_is_rejected(self):
        self.assertRejected("not-a-jws", "well-formed JWS")

    # --- request binding: htm, htu --------------------------------------------------

    def test_wrong_method_is_rejected(self):
        self.assertRejected(self._proof(htm="GET"), "htm does not match", method=METHOD)

    def test_wrong_url_is_rejected(self):
        self.assertRejected(self._proof(htu="https://mcp.internal.identity/mcp/admin"), "htu does not match")

    def test_wrong_host_is_rejected(self):
        self.assertRejected(self._proof(htu="https://attacker.example/mcp/tools/call"), "htu does not match")

    # --- freshness: iat, jti --------------------------------------------------------

    def test_stale_iat_is_rejected(self):
        self.assertRejected(self._proof(iat=int(self.clock.now) - 61), "stale")

    def test_future_iat_is_rejected(self):
        self.assertRejected(self._proof(iat=int(self.clock.now) + 30), "in the future")

    def test_replayed_jti_is_rejected(self):
        proof = self._proof()
        self._check(proof)
        self.assertRejected(proof, "Replayed proof")

    def test_replay_with_same_jti_new_signature_is_rejected(self):
        self._check(self._proof(jti="fixed-jti"))
        self.assertRejected(self._proof(jti="fixed-jti"), "Replayed proof")

    def test_jti_cache_expires_and_stale_iat_still_blocks_replay(self):
        proof = self._proof()
        self._check(proof)
        self.clock.now += 66  # past the cache TTL (60 s window + 5 s skew)
        self.assertRejected(proof, "stale")

    def test_rejected_proof_does_not_consume_its_jti(self):
        self.assertRejected(self._proof(jti="j-1", htm="GET"), "htm does not match")
        self._check(self._proof(jti="j-1"))

    def test_missing_jti_is_rejected(self):
        self.assertRejected(self._proof(omit=("jti",)), "Missing required claim 'jti'")

    # --- token binding: ath, cnf.jkt ------------------------------------------------

    def test_missing_ath_is_rejected(self):
        self.assertRejected(self._proof(omit=("ath",)), "Missing required claim 'ath'")

    def test_ath_for_another_token_is_rejected(self):
        other_token = self._access_token()
        self.assertRejected(self._proof(ath=access_token_hash(other_token + "x")), "ath does not match")

    def test_wrong_key_is_rejected(self):
        """A valid proof signed by a key other than the one the token is bound to (stolen token)."""
        attacker = ec.generate_private_key(ec.SECP256R1())
        self.assertRejected(self._proof(key=attacker, jwk=_public_jwk(attacker)), "does not match the token's cnf")

    def test_token_without_cnf_is_rejected(self):
        self.access_token = self._access_token(cnf={})
        self.assertRejected(self._proof(), "Missing required Proof-of-Possession")

    def test_dict_claims_cannot_satisfy_ath(self):
        with self.assertRaises(TokenValidationError):
            self.validator.validate_dpop_request({"sub": "x"}, self._proof(), METHOD, URI)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
