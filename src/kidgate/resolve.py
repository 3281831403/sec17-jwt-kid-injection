"""Key resolution for a multi tenant token gateway.

Six ordered stages: policy, token, kid, keyset, claims, result.
The registry is shared, so the kid stage must also prove that the
identifier belongs to the calling tenant before any material is used.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re

__all__ = (
    "ERROR",
    "STAGES",
    "profile",
    "compile_gateway",
    "parse_token",
    "resolve_key",
    "verify_signature",
    "check_claims",
    "finish",
    "run_resolve",
)

ERROR = "invalid gateway token"
STAGES = ("policy", "token", "kid", "keyset", "claims", "result")
ALG = "HS256"
MAX_KID = 48
MAX_TOKEN = 4096
B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
KID = re.compile(r"^([a-z][a-z0-9]*(?:-[a-z0-9]+){0,3})(?:#([0-9a-f]{8}))?$")
ROTATION_PREFIX = "rota-"
HEX = "0123456789abcdef"
CLAIM_KEYS = ("iss", "aud", "sub", "iat", "nbf", "exp", "jti")
CARRY = ("tenant", "issuer", "audience", "registry", "clock", "leeway", "ttl")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason, **extra):
    body = {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }
    body.update(extra)
    return body


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _decode(segment):
    if not isinstance(segment, str) or not 1 <= len(segment) <= 2048:
        _fail()
    for char in segment:
        if char not in B64URL:
            _fail()
    try:
        return base64.urlsafe_b64decode((segment + "=" * (-len(segment) % 4)).encode("ascii"))
    except (ValueError, TypeError):
        _fail()


def _json(segment):
    try:
        body = json.loads(_decode(segment).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        _fail()
    if not isinstance(body, dict):
        _fail()
    return body


def _thumbprint(secret):
    return hashlib.sha256(bytes.fromhex(secret)).hexdigest()[:8]


def _in_namespace(tenant, name):
    """The shared registry is partitioned by prefix; rotation keys are common."""
    return name == tenant or name.startswith(tenant + "-") or name.startswith(ROTATION_PREFIX)


def profile():
    """Report the stage order, algorithm and identifier budget."""
    return {
        "stages": list(STAGES),
        "alg": ALG,
        "max_kid": MAX_KID,
        "claims": list(CLAIM_KEYS),
    }


def compile_gateway(document):
    """Validate the gateway policy and the shared registry entries."""
    if not isinstance(document, dict) or set(document) != {"gateway"}:
        _fail()
    raw = _exact(
        document["gateway"],
        ("tenant", "issuer", "audience", "registry", "clock", "leeway", "ttl"),
    )
    tenant = _text(raw["tenant"], 16)
    if KID.match(tenant + "-x") is None:
        _fail()
    issuer = _text(raw["issuer"], 96)
    if not issuer.startswith("https://"):
        _fail()
    audience = _text(raw["audience"], 64)
    registry = []
    for item in _items(raw["registry"], 1, 6):
        entry = _exact(item, ("kid", "secret", "not_after"))
        kid = _text(entry["kid"], MAX_KID)
        if KID.match(kid) is None:
            _fail()
        secret = _text(entry["secret"], 64, 32)
        if any(char not in HEX for char in secret):
            _fail()
        for seen in registry:
            if seen["kid"] == kid:
                _fail()
        registry.append(
            {
                "kid": kid,
                "secret": secret,
                "not_after": _int(entry["not_after"], 0, 4102444800),
            }
        )
    clock = _int(raw["clock"], 0, 4102444800)
    leeway = _int(raw["leeway"], 0, 60)
    ttl = _int(raw["ttl"], 60, 3600)
    return {
        "state": "ready",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "tenant": tenant,
        "issuer": issuer,
        "audience": audience,
        "registry": registry,
        "clock": clock,
        "leeway": leeway,
        "ttl": ttl,
    }


def parse_token(gateway, token):
    """Split the compact form and check the protected header shape."""
    if gateway.get("state") != "ready":
        return gateway
    text = _text(token, MAX_TOKEN)
    parts = text.split(".")
    if len(parts) != 3:
        _fail()
    header = _json(parts[0])
    if set(header) != {"alg", "typ", "kid"}:
        _fail()
    if header["alg"] != ALG:
        return _skip("token", "unsupported_alg")
    if header["typ"] != "JWT":
        _fail()
    kid = _text(header["kid"], MAX_KID)
    claims = _json(parts[1])
    signature = _decode(parts[2])
    state = {key: gateway[key] for key in CARRY}
    state.update(
        {
            "state": "parsed",
            "stage": "token",
            "stages": list(STAGES[:2]),
            "kid": kid,
            "signing_input": parts[0] + "." + parts[1],
            "claims": claims,
            "signature": signature,
        }
    )
    return state


def resolve_key(parsed, cache):
    """Resolve one registry entry for a tenant scoped key identifier."""
    if parsed.get("state") != "parsed":
        return parsed
    raw = parsed["kid"]
    match = KID.match(raw)
    if match is None:
        _fail()
    name, printout = match.group(1), match.group(2)
    if not _in_namespace(parsed["tenant"], name):
        return _skip("kid", "kid_namespace")
    ticket = (parsed["tenant"], raw)
    keys = cache.setdefault("keys", {})
    entry = keys.get(ticket)
    if entry is None:
        matches = [
            candidate
            for candidate in parsed["registry"]
            if KID.match(candidate["kid"]).group(1) == name
        ]
        if len(matches) != 1:
            return _skip("kid", "unknown_kid")
        entry = matches[0]
    if parsed["clock"] >= entry["not_after"]:
        return _skip("kid", "key_expired")
    keys[ticket] = entry
    if printout is not None and printout != _thumbprint(entry["secret"]):
        return _skip("kid", "kid_mismatch")
    state = dict(parsed)
    state.update(
        {
            "state": "keyed",
            "stage": "kid",
            "stages": list(STAGES[:3]),
            "key_name": name,
            "key": entry,
        }
    )
    return state


def verify_signature(keyed):
    """Verify the signature, with the key identifier inside the signed bytes."""
    if keyed.get("state") != "keyed":
        return keyed
    if not keyed["signature"]:
        return _skip("keyset", "missing_signature")
    expected = hmac.new(
        bytes.fromhex(keyed["key"]["secret"]),
        (keyed["kid"] + "." + keyed["signing_input"]).encode("ascii"),
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(expected, keyed["signature"]):
        return _skip("keyset", "bad_signature")
    state = dict(keyed)
    state.update({"state": "signed", "stage": "keyset", "stages": list(STAGES[:4])})
    return state


def check_claims(signed, cache):
    """Check the claim set and burn the identifier against replay."""
    if signed.get("state") != "signed":
        return signed
    claims = signed["claims"]
    if not set(CLAIM_KEYS) <= set(claims):
        _fail()
    if set(claims) - set(CLAIM_KEYS) - {"scope"}:
        _fail()
    if claims["iss"] != signed["issuer"] or claims["aud"] != signed["audience"]:
        return _skip("claims", "bad_context")
    sub = _text(claims["sub"], 64)
    now = signed["clock"]
    leeway = signed["leeway"]
    iat = _int(claims["iat"], 0, 4102444800)
    nbf = _int(claims["nbf"], 0, 4102444800)
    exp = _int(claims["exp"], 0, 4102444800)
    if exp <= iat or exp - iat > signed["ttl"]:
        return _skip("claims", "bad_lifetime")
    if iat > now + leeway or nbf > now + leeway:
        return _skip("claims", "not_yet_valid")
    if now >= exp:
        return _skip("claims", "expired")
    jti = claims["jti"]
    if not isinstance(jti, str) or not 8 <= len(jti) <= 64:
        _fail()
    if any(char not in HEX for char in jti):
        _fail()
    used = cache.setdefault("replays", {})
    ticket = (signed["tenant"], jti)
    if ticket in used:
        return _skip("claims", "replayed")
    used[ticket] = exp
    scope = []
    if "scope" in claims:
        for item in _text(claims["scope"], 128, 1).split(" "):
            if not item or len(item) > 32:
                _fail()
            scope.append(item)
    state = dict(signed)
    state.update(
        {
            "state": "claimed",
            "stage": "claims",
            "stages": list(STAGES[:5]),
            "subject": sub,
            "jti": jti,
            "scope": scope,
        }
    )
    return state


def finish(claimed):
    """Derive a tenant scoped handle for the accepted token."""
    if claimed.get("state") != "claimed":
        return claimed
    material = json.dumps(
        {
            "tenant": claimed["tenant"],
            "iss": claimed["issuer"],
            "sub": claimed["subject"],
            "jti": claimed["jti"],
            "scope": claimed["scope"],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return {
        "state": "verified",
        "stage": "result",
        "stages": list(STAGES),
        "allowed": True,
        "tenant": claimed["tenant"],
        "subject": claimed["subject"],
        "key_name": claimed["key_name"],
        "jti": claimed["jti"],
        "scope": claimed["scope"],
        "handle": hashlib.sha256(material.encode("utf-8")).hexdigest()[:16],
    }


def run_resolve(document, token, cache=None):
    """Drive policy, token, kid, keyset, claims and result."""
    if cache is None:
        cache = {}
    try:
        gateway = compile_gateway(document)
    except (ValueError, TypeError):
        return _reject("policy", "malformed_policy")
    try:
        parsed = parse_token(gateway, token)
    except (ValueError, TypeError, AttributeError):
        return _reject("token", "malformed_token")
    if parsed.get("state") != "parsed":
        return parsed
    try:
        keyed = resolve_key(parsed, cache)
    except (ValueError, TypeError, KeyError):
        return _reject("kid", "malformed_kid")
    if keyed.get("state") != "keyed":
        return keyed
    try:
        signed = verify_signature(keyed)
    except (ValueError, TypeError, KeyError):
        return _reject("keyset", "malformed_signature")
    if signed.get("state") != "signed":
        return signed
    try:
        claimed = check_claims(signed, cache)
    except (ValueError, TypeError, KeyError):
        return _reject("claims", "malformed_claims")
    if claimed.get("state") != "claimed":
        return claimed
    try:
        return finish(claimed)
    except (ValueError, TypeError, KeyError):
        return _reject("result", "malformed_result")