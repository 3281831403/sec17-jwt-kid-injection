"""Public acceptance tests for tenant scoped key resolution."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from kidgate import (
    STAGES,
    check_claims,
    compile_gateway,
    finish,
    parse_token,
    resolve_key,
    run_resolve,
    verify_signature,
)

TENANT = "acme"
ISSUER = "https://idp.example"
AUDIENCE = "api://acme"
CLOCK = 1700000000
SECRET_A = "00112233445566778899aabbccddeeff"
SECRET_B = "ffeeddccbbaa99887766554433221100"
SECRET_R = "8899aabbccddeeff0011223344556677"
NOT_AFTER = CLOCK + 86400


def b64(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def claims(**over):
    raw = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "u-1",
        "iat": CLOCK - 60,
        "nbf": CLOCK - 60,
        "exp": CLOCK + 600,
        "jti": "a1b2c3d4e5f6a7b8",
    }
    raw.update(over)
    return raw


def make(kid, secret, body=None, alg="HS256", typ="JWT"):
    header = {"alg": alg, "typ": typ, "kid": kid}
    head = b64(json.dumps(header, separators=(",", ":")).encode())
    tail = b64(json.dumps(body or claims(), separators=(",", ":")).encode())
    signed = hmac.new(
        bytes.fromhex(secret), (kid + "." + head + "." + tail).encode(), hashlib.sha256
    ).digest()
    return head + "." + tail + "." + b64(signed)


def gateway(**over):
    raw = {
        "tenant": TENANT,
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "registry": [
            {"kid": "acme-2026-01", "secret": SECRET_A, "not_after": NOT_AFTER},
            {"kid": "acme-2025-12", "secret": SECRET_A, "not_after": NOT_AFTER},
            {"kid": "rota-1", "secret": SECRET_R, "not_after": NOT_AFTER},
            {"kid": "beta-2026-01", "secret": SECRET_B, "not_after": NOT_AFTER},
        ],
        "clock": CLOCK,
        "leeway": 30,
        "ttl": 900,
    }
    raw.update(over)
    return {"gateway": raw}


def test_foreign_namespace_key_is_refused():
    token = make("beta-2026-01", SECRET_B)
    state = run_resolve(gateway(), token)
    assert state["state"] == "skipped"
    assert state["reason"] == "kid_namespace"
    assert state["stages"] == list(STAGES[:3])


def test_key_identifier_grammar_is_lowercase_dashed():
    token = make("ACME-2026-01", SECRET_A)
    state = run_resolve(gateway(), token)
    assert state["state"] == "rejected"


def test_registry_identifiers_must_be_unique():
    with pytest.raises(ValueError):
        compile_gateway(
            gateway(
                registry=[
                    {"kid": "acme-1", "secret": SECRET_A, "not_after": NOT_AFTER},
                    {"kid": "acme-1", "secret": SECRET_B, "not_after": NOT_AFTER},
                ]
            )
        )


def test_unknown_identifier_never_falls_back():
    token = make("acme-9999", SECRET_A)
    state = run_resolve(gateway(), token)
    assert state["state"] == "skipped"
    assert state["reason"] == "unknown_kid"


def test_only_the_declared_algorithm_is_accepted():
    token = make("acme-2026-01", SECRET_A, alg="HS512")
    state = run_resolve(gateway(), token)
    assert state["state"] == "skipped"
    assert state["reason"] == "unsupported_alg"