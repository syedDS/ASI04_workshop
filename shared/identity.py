"""
Shared workload-identity helper (control-plane client + verifier).

Client side (agents): mint short-lived tokens from the STS and attach them to
outbound calls through shared/outbound.py. Verifier side (tool services): a
Flask decorator that checks the token on an incoming request.

CONTROL_MODE gates enforcement (new control, default off):
  off      - no token required or attached; services keep standing credentials.
  monitor  - verify and log missing/invalid tokens, but allow the request.
  enforce  - reject missing/invalid tokens.

Tokens are HMAC-signed by the STS (control-plane/sts) and verified offline here
with the same signing key - the verifier never has to call the STS.
"""
import base64
import functools
import hashlib
import hmac
import json
import os
import time

from flask import g, jsonify, request

CONTROL_MODE = os.getenv("CONTROL_MODE", "off").lower()
STS_URL = os.getenv("CONTROL_STS_URL", "http://sts:9000")
STS_SIGNING_KEY = os.getenv("STS_SIGNING_KEY", "").encode()
AGENT_ID = os.getenv("TELEMETRY_SERVICE_NAME", "unknown-agent")
TOKEN_HEADER = "X-Identity-Token"


def control_mode():
    return CONTROL_MODE


def is_enforced():
    return CONTROL_MODE == "enforce"


def _b64decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ── Client side ──────────────────────────────────────────────────────────────

def mint_token(scopes, tenant=None, ttl=120):
    """Request a short-lived signed token from the STS (through shared/outbound,
    so the mint is itself traced). Returns the token string, or None on
    failure - the caller then proceeds with its standing credential."""
    try:
        import outbound
        resp = outbound.post(
            f"{STS_URL}/token",
            action="sts_token",
            json={"agent_id": AGENT_ID, "scopes": scopes, "tenant": tenant, "ttl": ttl},
            timeout=3,
        )
        if resp.status_code == 200:
            return resp.json().get("token")
    except Exception:
        pass
    return None


def attach_token(headers=None, scopes=None, tenant=None, ttl=120):
    """Return a headers dict with an identity token attached when the control is
    active (monitor/enforce). In off, returns headers unchanged so the caller
    keeps using its standing credentials."""
    headers = dict(headers or {})
    if CONTROL_MODE == "off":
        return headers
    token = mint_token(scopes or [], tenant=tenant, ttl=ttl)
    if token:
        headers[TOKEN_HEADER] = token
    return headers


# ── Verifier side ────────────────────────────────────────────────────────────

def verify(token, required_scopes=None):
    """Offline verify of signature, expiry and scopes.
    Returns (ok: bool, claims: dict|None, reason: str)."""
    if not token:
        return False, None, "missing"
    if not STS_SIGNING_KEY:
        return False, None, "no-key"
    try:
        payload_b64, sig = token.split(".", 1)
    except ValueError:
        return False, None, "malformed"
    expected = hmac.new(STS_SIGNING_KEY, payload_b64.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return False, None, "bad-signature"
    try:
        claims = json.loads(_b64decode(payload_b64))
    except Exception:
        return False, None, "malformed"
    if claims.get("exp", 0) < int(time.time()):
        return False, claims, "expired"
    if required_scopes:
        have = set(claims.get("scopes") or [])
        if not set(required_scopes).issubset(have):
            return False, claims, "insufficient-scope"
    return True, claims, "ok"


def current_identity():
    """Verified claims for the request in flight (or None). Routes use this for
    resource-specific checks such as tenant ownership."""
    return getattr(g, "_identity_claims", None)


def require_identity(required_scopes=None):
    """Flask decorator. off: pass-through (standing credentials). monitor:
    verify, log missing/invalid, still allow. enforce: verify and reject
    missing/invalid. On success the claims are stashed for current_identity()."""
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            g._identity_claims = None
            if CONTROL_MODE == "off":
                return fn(*args, **kwargs)
            token = request.headers.get(TOKEN_HEADER, "")
            ok, claims, reason = verify(token, required_scopes)
            if ok:
                g._identity_claims = claims
            elif CONTROL_MODE == "enforce":
                print(f"[identity] REJECT {request.path} reason={reason}", flush=True)
                return jsonify({"error": "identity token required", "reason": reason}), 401
            else:
                print(f"[identity] MONITOR {request.path} token={reason} (allowed)", flush=True)
            return fn(*args, **kwargs)
        return wrapper
    return decorator
