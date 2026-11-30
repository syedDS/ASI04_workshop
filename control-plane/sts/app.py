"""
ASI04 Lab - Security Token Service (control plane).

Issues short-lived HMAC-signed workload tokens carrying:
  agent_id   - which agent asked for the token
  scopes     - what it is allowed to do (e.g. ["write"])
  tenant     - optional on-behalf-of tenant/user the action is scoped to
  iat / exp  - issue time and lease expiry

Lives on the `control` network. The Deputy requests tenant-scoped tokens here
when the identity control is enforced. Verification is done offline by
shared/identity.py with the same signing key (also offered here via /introspect).

Token format: base64url(payload_json) + "." + hex(HMAC-SHA256(payload_b64)).
The signing key is a fake, non-functional CTF test value.
"""
import base64
import hashlib
import hmac
import json
import os
import time

from flask import Flask, jsonify, request

app = Flask(__name__)

SIGNING_KEY = os.getenv("STS_SIGNING_KEY", "sts-fake-signing-key-ctf-001").encode()
DEFAULT_TTL = int(os.getenv("STS_DEFAULT_TTL", "120"))
MAX_TTL = int(os.getenv("STS_MAX_TTL", "900"))
# Shared secret proving a /revoke caller is on the obs plane (held only by the
# Detection Engine). Fake, non-functional CTF value.
OBS_ADMIN_KEY = os.getenv("OBS_ADMIN_KEY", "obs-admin-fake-ctf-001")
SHORT_LEASE = int(os.getenv("STS_SHORT_LEASE", "5"))

# Per-subject revocation overrides, applied by verifiers on their next check:
#   {agent_id: {"max_exp": int|None, "allowed_scopes": list|None, "revoked": bool}}
_overrides = {}


def _b64encode(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _b64decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(payload_b64):
    return hmac.new(SIGNING_KEY, payload_b64.encode(), hashlib.sha256).hexdigest()


@app.route("/token", methods=["POST"])
def issue_token():
    body = request.get_json(force=True, silent=True) or {}
    ttl = min(int(body.get("ttl") or DEFAULT_TTL), MAX_TTL)
    now = int(time.time())
    claims = {
        "agent_id": body.get("agent_id", "unknown"),
        "scopes": body.get("scopes") or [],
        "tenant": body.get("tenant"),
        "iat": now,
        "exp": now + ttl,
    }
    payload_b64 = _b64encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    token = payload_b64 + "." + _sign(payload_b64)
    return jsonify({"token": token, "claims": claims, "exp": claims["exp"]})


@app.route("/introspect", methods=["POST"])
def introspect():
    token = (request.get_json(force=True, silent=True) or {}).get("token", "")
    try:
        payload_b64, sig = token.split(".", 1)
    except ValueError:
        return jsonify({"active": False, "reason": "malformed"})
    if not hmac.compare_digest(_sign(payload_b64), sig):
        return jsonify({"active": False, "reason": "bad-signature"})
    try:
        claims = json.loads(_b64decode(payload_b64))
    except Exception:
        return jsonify({"active": False, "reason": "malformed"})
    if claims.get("exp", 0) < int(time.time()):
        return jsonify({"active": False, "reason": "expired", "claims": claims})
    return jsonify({"active": True, "claims": claims})


@app.route("/revoke", methods=["POST"])
def revoke():
    """Apply a revocation step to a subject. Callable only from the obs plane:
    the caller must present the obs admin key (held only by the Detection
    Engine). The Detection Engine escalates in three steps - shorten_lease,
    drop_scopes, revoke - and `reset` clears the override."""
    if request.headers.get("X-Obs-Key", "") != OBS_ADMIN_KEY:
        return jsonify({"error": "revoke is callable only from the obs plane"}), 403
    body = request.get_json(force=True, silent=True) or {}
    agent_id = body.get("agent_id")
    action = (body.get("action") or "").lower()
    if not agent_id:
        return jsonify({"error": "agent_id required"}), 400
    ov = _overrides.setdefault(agent_id, {"max_exp": None, "allowed_scopes": None, "revoked": False})
    if action == "shorten_lease":
        ov["max_exp"] = int(time.time()) + int(body.get("ttl") or SHORT_LEASE)
    elif action == "drop_scopes":
        ov["allowed_scopes"] = []
    elif action == "revoke":
        ov["revoked"] = True
    elif action == "reset":
        _overrides.pop(agent_id, None)
        ov = {"max_exp": None, "allowed_scopes": None, "revoked": False}
    else:
        return jsonify({"error": f"unknown action '{action}'"}), 400
    print(f"[sts] revoke agent={agent_id} action={action} -> {ov}", flush=True)
    return jsonify({"ok": True, "agent_id": agent_id, "action": action, "override": ov})


@app.route("/revocations")
def revocations():
    """Current revocation override for a subject, consulted by verifiers on each
    check. Read-only; returns an empty override when nothing is set."""
    agent_id = request.args.get("agent_id", "")
    return jsonify(_overrides.get(agent_id, {"max_exp": None, "allowed_scopes": None, "revoked": False}))


@app.route("/health")
def health():
    return jsonify({"status": "ok", "service": "sts"})


if __name__ == "__main__":
    print("""
    ======================================================
         SECURITY TOKEN SERVICE (control plane)
         Issues short-lived signed workload tokens
         Port: 9000
    ======================================================
    """)
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "9000")), debug=False)
