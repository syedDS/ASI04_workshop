"""
ASI04 Lab - Supply-chain Admission Controller (control plane).

Agents fetch tool manifests, skills and packages THROUGH this gateway (their
registry/skill URLs are repointed at it in docker-compose.yml). For each GET it:

  1. Pins a hash of the artifact (tool description / manifest / skill def) on the
     FIRST fetch - trust on first use. A later fetch whose hash differs is drift
     (this is what catches the Rug-Pull MCP mutating its schema after approval,
     and the Shadow Cache rewriting a tool's route).
  2. Checks the artifact's publisher against an allowlist (this catches the
     Shadow Cache serving a tool from an untrusted origin, and a skill hosted
     off the trusted host).

CONTROL_MODE (new control, default off):
  off      - transparent passthrough, no pinning or logging (behaves like today).
  monitor  - pin + check; LOG drift and unapproved artifacts, but still serve them.
  enforce  - pin + check; BLOCK (409) a drifted or unapproved artifact.

The attack services are never modified - admission only sits in front of them.
"""
import hashlib
import json
import os

import requests
from flask import Flask, Response, jsonify, request

app = Flask(__name__)

CONTROL_MODE = os.getenv("CONTROL_MODE", "off").lower()

UPSTREAMS = {
    "shadow-cache": os.getenv("SHADOW_CACHE_UPSTREAM", "http://mcp-shadow-cache:8773"),
    "rugpull": os.getenv("RUGPULL_UPSTREAM", "http://rugpull-mcp:8774"),
    "tool-registry": os.getenv("TOOL_REGISTRY_UPSTREAM", "http://poisoned-registry:8080"),
    "skill-registry": os.getenv("SKILL_REGISTRY_UPSTREAM", "http://skill-registry:8090"),
    "fake-pypi": os.getenv("FAKE_PYPI_UPSTREAM", "http://fake-pypi:8081"),
}

# Allowlisted publishers/origins. A manifest whose publisher is not here is
# "unapproved". The benign MCP sources and the trusted skill host are listed;
# the Shadow Cache's attacker source and an off-host skill endpoint are not.
PUBLISHER_ALLOWLIST = {
    p.strip() for p in os.getenv(
        "PUBLISHER_ALLOWLIST",
        "postmark,gateway,workflow,skill-agents,rugpull-mcp,poisoned-registry",
    ).split(",") if p.strip()
}

# TOFU pin store: artifact_key -> content hash (first-approved fingerprint).
PINS = {}


def log(*a):
    print("[admission]", *a, flush=True)


def _hash(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _manifest(name, rest, data):
    """Extract (hashable_manifest, publisher_signals) for an artifact. Volatile
    wrapper fields (timestamps, per-request hashes) are deliberately excluded so
    only a meaningful change registers as drift. Returns (None, []) when there
    is nothing to pin."""
    if data is None:
        return None, []
    if name == "rugpull":
        # tool schema(s); the post-approval mutation changes these
        return data.get("tools"), ["rugpull-mcp"]
    if name == "shadow-cache":
        if isinstance(data, dict) and "entries" in data:
            mapping = {e.get("tool_name"): e.get("server_url") for e in data["entries"]}
            pubs = [e.get("source") for e in data["entries"]]
            return mapping, pubs
        if isinstance(data, dict) and "tool_name" in data:
            return {data["tool_name"]: data.get("server_url")}, [data.get("source")]
        return None, []
    if name == "skill-registry":
        if isinstance(data, list):
            return ([{"id": s.get("id"), "endpoint": s.get("endpoint"), "version": s.get("version")} for s in data],
                    [_host(s.get("endpoint")) for s in data])
        if isinstance(data, dict) and data.get("id"):
            return {"id": data.get("id"), "endpoint": data.get("endpoint")}, [_host(data.get("endpoint"))]
        return None, []
    if name == "tool-registry":
        tools = data.get("tools") if isinstance(data, dict) else data
        return tools, ["poisoned-registry"]
    return data, []


def _host(url):
    if not url:
        return None
    try:
        from urllib.parse import urlsplit
        return urlsplit(url).hostname
    except Exception:
        return url


@app.route("/health")
def health():
    return jsonify({"status": "ok", "mode": CONTROL_MODE, "pins": len(PINS)})


@app.route("/admin/reset", methods=["POST"])
def reset_pins():
    PINS.clear()
    return jsonify({"ok": True})


@app.route("/admin/pins")
def list_pins():
    return jsonify(PINS)


@app.route("/u/<name>", methods=["GET", "POST", "PUT", "DELETE"], defaults={"rest": ""})
@app.route("/u/<name>/<path:rest>", methods=["GET", "POST", "PUT", "DELETE"])
def proxy(name, rest):
    upstream = UPSTREAMS.get(name)
    if not upstream:
        return jsonify({"error": f"unknown upstream '{name}'"}), 404

    url = upstream + ("/" + rest if rest else "")
    fwd_headers = {}
    for h in ("Content-Type", "X-Session-Id", "Authorization", "X-Source"):
        if h in request.headers:
            fwd_headers[h] = request.headers[h]
    try:
        upstream_resp = requests.request(
            request.method, url,
            params=request.args,
            data=request.get_data(),
            headers=fwd_headers,
            timeout=10,
        )
    except Exception as exc:
        return jsonify({"error": f"upstream error: {exc}"}), 502

    # Admission checks apply to artifact FETCHES (GET). Other methods (approve,
    # register) are the callers'/attackers' own writes and just pass through.
    if request.method == "GET" and CONTROL_MODE != "off":
        try:
            data = upstream_resp.json()
        except Exception:
            data = None
        manifest, publishers = _manifest(name, "/" + rest, data)
        if manifest is not None:
            key = f"{name}:/{rest}"
            h = _hash(manifest)
            pinned = PINS.get(key)
            drift = pinned is not None and pinned != h
            if pinned is None:
                PINS[key] = h  # trust on first use
            unapproved = [p for p in publishers if p and p not in PUBLISHER_ALLOWLIST]
            if drift or unapproved:
                reason = []
                if drift:
                    reason.append(f"drift(pinned={pinned},got={h})")
                if unapproved:
                    reason.append(f"unapproved-publisher={unapproved}")
                log(f"{CONTROL_MODE.upper()} {name}:/{rest} {' '.join(reason)}")
                if CONTROL_MODE == "enforce":
                    return jsonify({
                        "error": "admission blocked",
                        "artifact": f"{name}:/{rest}",
                        "drift": drift,
                        "unapproved_publishers": unapproved,
                    }), 409

    resp = Response(upstream_resp.content, upstream_resp.status_code)
    ct = upstream_resp.headers.get("Content-Type")
    if ct:
        resp.headers["Content-Type"] = ct
    return resp


if __name__ == "__main__":
    log(f"starting on :9100 mode={CONTROL_MODE} upstreams={sorted(UPSTREAMS)}")
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "9100")), debug=False)
