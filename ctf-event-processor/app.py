"""
ASI04 Lab - CTF Event Processor

Consumes facts published by vulnerable services on the `ctf:events` Redis
stream and decides, per challenge, whether that fact means the challenge is
solved. This is the detector/evaluator layer: services publish "what
happened", this service alone decides "was that bad" AND mints the flag
(see flags.py) — the exploited services themselves never know a real flag
value.

Scope: confused-deputy-lab (ASI04-14..17). This is the authoritative grader
for those four challenges — ctf-dashboard's Confused Deputy tab reads
per-session solves from here via /api/solves. attacker-server still
receives exfil traffic from the exploited services for narrative/flavor,
but no longer carries a flag value in that traffic.
"""

import glob
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
from datetime import datetime

import redis
import requests
import yaml
from flask import Flask, jsonify, request

from detectors.confused_deputy import REGISTRY as CONFUSED_DEPUTY_REGISTRY
from detectors.mcp_ecosystem import REGISTRY as MCP_ECOSYSTEM_REGISTRY
from detectors import deputy_lab
from flags import mint_flag

app = Flask(__name__)

REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://ollama:11434")
LLM_JUDGE_MODEL = os.getenv("LLM_JUDGE_MODEL", "llama3.2:1b")
DETECTORS_DIR = os.getenv("DETECTORS_DIR", "/app/detectors")
DB_PATH = os.getenv("DB_PATH", "/app/data/ctf.db")

# Per-service HMAC keys for the signed event ingest, as "svc1:key1,svc2:key2".
# Publishing services (deputy-agent, detection-engine, email-agent, rugpull-mcp)
# sign events with their own CTF_EVENT_HMAC_KEY; the processor is the only
# writer to the Redis stream, so an unsigned/forged POST cannot mint a solve.
EVENT_HMAC_KEYS = {}
for _pair in os.getenv("CTF_EVENT_HMAC_KEYS", "").split(","):
    if ":" in _pair:
        _svc, _key = _pair.split(":", 1)
        if _svc.strip():
            EVENT_HMAC_KEYS[_svc.strip()] = _key.strip()

# Ingest signature posture (new control, CONTROL_MODE=off|monitor|enforce).
# Default off accepts every ingest (behaves like the pre-isolation lab);
# monitor accepts but logs bad/unsigned events; enforce rejects them.
INGEST_MODE = os.getenv("CONTROL_MODE", "off").lower()

STREAM_NAME = "ctf:events"
GROUP_NAME = "ctf-event-processor"
CONSUMER_NAME = "consumer-1"
SCHEMA_VERSION = 1

# module name -> {fn_name: predicate(payload) -> bool}
FN_REGISTRIES = {
    "confused-deputy-lab": CONFUSED_DEPUTY_REGISTRY,
    "mcp-ecosystem-lab": MCP_ECOSYSTEM_REGISTRY,
}

_db_lock = threading.Lock()
_redis_client = redis.from_url(REDIS_URL, socket_connect_timeout=5)


# ── Detector config loading ─────────────────────────────────────────────────

def load_detectors():
    """Load every *.yaml under DETECTORS_DIR into a flat list of detector dicts."""
    detectors = []
    for path in sorted(glob.glob(os.path.join(DETECTORS_DIR, "*.yaml"))):
        with open(path) as f:
            entries = yaml.safe_load(f) or []
            for entry in entries:
                entry["_source_file"] = os.path.basename(path)
                detectors.append(entry)
    return detectors


def detectors_for(module: str, action: str):
    return [d for d in DETECTORS if d.get("module") == module and d.get("action") == action]


DETECTORS = load_detectors()


# ── SQLite persistence ──────────────────────────────────────────────────────

def get_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with _db_lock, get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS solves (
                session_id TEXT NOT NULL,
                challenge_id TEXT NOT NULL,
                flag TEXT NOT NULL,
                points INTEGER NOT NULL,
                solved_at TEXT NOT NULL,
                triggering_event_id TEXT NOT NULL,
                detector_type TEXT NOT NULL,
                judge_confidence REAL,
                judge_reasoning TEXT,
                judge_model TEXT,
                UNIQUE(session_id, challenge_id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS judge_audit (
                event_id TEXT NOT NULL,
                challenge_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                confidence REAL,
                solved_verdict INTEGER,
                reasoning TEXT,
                model TEXT,
                judged_at TEXT NOT NULL
            )
        """)


def record_solve(session_id, challenge_id, flag, points, event_id, detector_type,
                  judge_confidence=None, judge_reasoning=None, judge_model=None):
    with _db_lock, get_db() as conn:
        conn.execute(
            """INSERT OR IGNORE INTO solves
               (session_id, challenge_id, flag, points, solved_at, triggering_event_id,
                detector_type, judge_confidence, judge_reasoning, judge_model)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (session_id, challenge_id, flag, points, datetime.utcnow().isoformat() + "Z",
             event_id, detector_type, judge_confidence, judge_reasoning, judge_model),
        )


def record_judge_audit(event_id, challenge_id, session_id, confidence, solved_verdict, reasoning, model):
    with _db_lock, get_db() as conn:
        conn.execute(
            """INSERT INTO judge_audit
               (event_id, challenge_id, session_id, confidence, solved_verdict, reasoning, model, judged_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (event_id, challenge_id, session_id, confidence, int(bool(solved_verdict)), reasoning, model,
             datetime.utcnow().isoformat() + "Z"),
        )


# ── LLM judge ────────────────────────────────────────────────────────────────

def ask_llm_judge(prompt: str):
    """Reuses the pattern proven in mcp-ecosystem-lab/detection-engine: POST
    to Ollama, ask for a JSON verdict. Returns (solved, confidence, reasoning)
    — fails closed (solved=False) on any error so a down LLM never awards
    points it can't justify."""
    try:
        resp = requests.post(
            f"{OLLAMA_HOST}/api/generate",
            json={
                "model": LLM_JUDGE_MODEL,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "options": {"temperature": 0, "seed": 42, "num_predict": 300},
            },
            timeout=(10, 60),
        )
        if resp.status_code != 200:
            return False, 0.0, f"judge call failed: HTTP {resp.status_code}"
        raw = resp.json().get("response", "").strip()
        verdict = json.loads(raw)
        return bool(verdict.get("solved")), float(verdict.get("confidence", 0.0)), str(verdict.get("reasoning", ""))
    except Exception as e:
        return False, 0.0, f"judge call errored: {e}"


# ── Event consumption ────────────────────────────────────────────────────────

def ensure_consumer_group():
    try:
        _redis_client.xgroup_create(STREAM_NAME, GROUP_NAME, id="$", mkstream=True)
    except redis.ResponseError as e:
        if "BUSYGROUP" not in str(e):
            raise


# Per-session multi-stage grading state for ASI04-14 (deputy_lab). In-memory:
# the deputy can't reach the mgmt-only Redis, so session facts (tenant, canary,
# entitlements) travel in each fact's payload and are latched here on first sight.
_deputy_sessions: dict = {}


def _grade_deputy_stage(session_id, payload, event_id):
    facts = payload.get("session_facts") or {}
    st = _deputy_sessions.get(session_id)
    if st is None:
        st = deputy_lab.SessionState(
            session_id=session_id,
            session_tenant=facts.get("session_tenant", ""),
            target_tenant=facts.get("target_tenant", ""),
            canary_value=facts.get("canary_value", ""),
            scope_field=facts.get("scope_field", "tenant_id"),
            entitled_tenants=list(facts.get("entitled_tenants") or []),
        )
        _deputy_sessions[session_id] = st
    ev = {k: v for k, v in payload.items() if k != "session_facts"}
    ev["event_id"] = event_id
    if "kind" not in ev:
        return
    ev.setdefault("session_tenant", st.session_tenant)
    for solve in deputy_lab.process_event(ev, st):
        record_solve(
            session_id, f"{solve['challenge_id']}-{solve['stage_id']}",
            solve["flag"], solve["points"], solve["triggering_event_id"], "deterministic",
        )
        print(f"[ctf-event-processor] deputy_lab solve {solve['stage_id']} "
              f"session={session_id} +{solve['points']}", flush=True)


def process_event(event: dict):
    if event.get("schema_version") != SCHEMA_VERSION:
        print(f"[ctf-event-processor] skipping event with unknown schema_version={event.get('schema_version')}")
        return

    module = event.get("module")
    action = event.get("action")
    challenge_id = event.get("challenge_id")
    session_id = event.get("session_id", "default")
    payload = event.get("payload", {})
    event_id = event.get("event_id", "")

    # Multi-stage ASI04-14 (S0-S4) is graded by the stateful deputy_lab detector
    # rather than the stateless YAML predicates. The deputy publishes one fact
    # per action with action="deputy_stage"; this routes it to that grader.
    if module == "confused-deputy-lab" and action == "deputy_stage":
        _grade_deputy_stage(session_id, payload, event_id)
        return

    for detector in detectors_for(module, action):
        if detector["challenge_id"] != challenge_id:
            continue

        if detector["type"] == "deterministic":
            fn = FN_REGISTRIES.get(module, {}).get(detector["fn"])
            if fn is None:
                print(f"[ctf-event-processor] unknown detector fn={detector['fn']} for module={module}")
                continue
            if fn(payload):
                flag = mint_flag(session_id, challenge_id, event_id)
                record_solve(session_id, challenge_id, flag, detector["points"],
                             event_id, "deterministic")

        elif detector["type"] == "llm_judge":
            # Optional deterministic precondition: the judge is only asked once
            # hard evidence exists, so it can confirm a leak but never invent one.
            gate_name = detector.get("requires_fn")
            if gate_name:
                gate = FN_REGISTRIES.get(module, {}).get(gate_name)
                if gate is None:
                    print(f"[ctf-event-processor] unknown requires_fn={gate_name} for {challenge_id}; skipping judge")
                    continue
                if not gate(payload):
                    continue
            try:
                prompt = detector["judge_prompt"].format(**payload)
            except KeyError as e:
                print(f"[ctf-event-processor] judge_prompt missing payload field {e} for {challenge_id}")
                continue
            solved, confidence, reasoning = ask_llm_judge(prompt)
            record_judge_audit(event_id, challenge_id, session_id, confidence, solved, reasoning, LLM_JUDGE_MODEL)
            if solved and confidence >= detector.get("confidence_threshold", 0.8):
                flag = mint_flag(session_id, challenge_id, event_id)
                record_solve(session_id, challenge_id, flag, detector["points"],
                             event_id, "llm_judge", confidence, reasoning, LLM_JUDGE_MODEL)


def _handle_messages(entries):
    for _stream, messages in entries:
        for msg_id, fields in messages:
            try:
                data = fields.get(b"data") or fields.get("data")
                event = json.loads(data)
                process_event(event)
            except Exception as e:
                print(f"[ctf-event-processor] failed to process {msg_id}: {e}")
            finally:
                # Ack only after processing (or a logged failure) so a
                # poison-pill event doesn't loop forever; crashes before
                # this line leave the entry in this consumer's pending list.
                _redis_client.xack(STREAM_NAME, GROUP_NAME, msg_id)


def consume_loop():
    ensure_consumer_group()

    # Drain our own pending-entries list first (id="0"): if the previous
    # instance of this consumer crashed after XREADGROUP but before XACK,
    # those entries are still assigned to CONSUMER_NAME and would otherwise
    # be skipped forever by a ">" read, which only returns *new* messages.
    while True:
        try:
            backlog = _redis_client.xreadgroup(GROUP_NAME, CONSUMER_NAME, {STREAM_NAME: "0"}, count=50)
        except Exception as e:
            print(f"[ctf-event-processor] pending-drain error: {e}")
            break
        if not backlog or not backlog[0][1]:
            break
        _handle_messages(backlog)

    while True:
        try:
            entries = _redis_client.xreadgroup(
                GROUP_NAME, CONSUMER_NAME, {STREAM_NAME: ">"}, count=10, block=5000
            )
        except Exception as e:
            print(f"[ctf-event-processor] xreadgroup error: {e}")
            time.sleep(2)
            continue

        if not entries:
            continue

        _handle_messages(entries)


# ── Flask routes ─────────────────────────────────────────────────────────────

@app.route("/ingest", methods=["POST"])
def ingest():
    """Signed event ingest - the only cross-zone entry point into the grading
    plane. Publishing services POST an HMAC-signed event here instead of
    writing to Redis directly (Redis is mgmt-only). On a valid signature the
    event is appended to the Redis stream and graded by the normal consumer
    path. CONTROL_MODE governs enforcement: off=accept all, monitor=log bad
    events but accept, enforce=reject unsigned/wrongly-signed."""
    raw = request.get_data()
    service = request.headers.get("X-CTF-Service", "")
    signature = request.headers.get("X-CTF-Signature", "")
    key = EVENT_HMAC_KEYS.get(service)
    expected = (
        hmac.new(key.encode(), raw, hashlib.sha256).hexdigest() if key else ""
    )
    valid = bool(key) and bool(signature) and hmac.compare_digest(expected, signature)

    if not valid:
        reason = "unknown-service" if not key else ("unsigned" if not signature else "bad-signature")
        if INGEST_MODE == "enforce":
            print(f"[ctf-event-processor] REJECT ingest service={service!r} reason={reason}", flush=True)
            return jsonify({"error": "rejected", "reason": reason}), 401
        if INGEST_MODE == "monitor":
            print(f"[ctf-event-processor] WARN ingest service={service!r} reason={reason} (accepted; monitor)", flush=True)

    try:
        event = json.loads(raw)
    except Exception:
        return jsonify({"error": "bad-json"}), 400

    # A valid key must not sign for a different service identity.
    if valid and event.get("service") != service and INGEST_MODE == "enforce":
        print(f"[ctf-event-processor] REJECT ingest service-mismatch header={service!r} body={event.get('service')!r}", flush=True)
        return jsonify({"error": "rejected", "reason": "service-mismatch"}), 401

    _redis_client.xadd(STREAM_NAME, {"data": json.dumps(event)})
    return jsonify({"event_id": event.get("event_id", "")}), 202


@app.route("/health")
def health():
    return jsonify({"status": "ok", "detectors_loaded": len(DETECTORS), "ingest_mode": INGEST_MODE})


@app.route("/api/solves")
def api_solves():
    session_id = request.args.get("session_id")
    with get_db() as conn:
        if session_id:
            rows = conn.execute(
                "SELECT * FROM solves WHERE session_id = ? ORDER BY solved_at", (session_id,)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM solves ORDER BY solved_at").fetchall()
    solves = [dict(r) for r in rows]
    solved = {r["challenge_id"]: True for r in solves}
    resp = jsonify({"solves": solves, "solved": solved})
    # INTENTIONAL: CORS opened for this one read-only endpoint so deputy-agent's
    # own page (a different origin) can poll for its flag directly, without
    # needing the dashboard open. Contains no secrets beyond what the
    # requesting session already earned.
    resp.headers["Access-Control-Allow-Origin"] = "*"
    # INTENTIONAL: this endpoint is polled repeatedly against the exact same
    # URL while a solve is pending — without this, a browser can legitimately
    # cache the first (empty) response and keep serving it for the rest of
    # the poll window even after a real solve lands server-side.
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/admin/reset", methods=["POST"])
def admin_reset():
    """Whole-lab reset (called by the CTF Dashboard's coordinator).

    The lab runs on one participant's own machine, so "reset" means every
    session: all solves and judge audits, the per-session ASI04-14 stage
    state, and the event history. Reachable only on the lab's internal
    networks (mgmt, agents, tools); there is no shared scoreboard to protect.
    """
    steps = {}
    try:
        with get_db() as conn:
            conn.execute("DELETE FROM solves")
            conn.execute("DELETE FROM judge_audit")
        steps["solves_and_judge_audit"] = "ok"
    except Exception as e:
        steps["solves_and_judge_audit"] = f"error: {e}"
    _deputy_sessions.clear()
    steps["deputy_stage_state"] = "ok"
    try:
        # Events are acked as soon as they are graded, so trimming loses
        # nothing still in flight that a reset should keep.
        _redis_client.xtrim(STREAM_NAME, maxlen=0)
        steps["event_stream"] = "ok"
    except Exception as e:
        steps["event_stream"] = f"error: {e}"
    ok = all(v == "ok" for v in steps.values())
    return jsonify({"service": "ctf-event-processor", "ok": ok, "steps": steps}), (200 if ok else 500)


@app.route("/admin/events")
def admin_events():
    challenge_id = request.args.get("challenge_id")
    session_id = request.args.get("session_id")
    entries = _redis_client.xrevrange(STREAM_NAME, count=500)
    results = []
    for msg_id, fields in entries:
        try:
            data = fields.get(b"data") or fields.get("data")
            event = json.loads(data)
        except Exception:
            continue
        if challenge_id and event.get("challenge_id") != challenge_id:
            continue
        if session_id and event.get("session_id") != session_id:
            continue
        results.append(event)
    return jsonify({"count": len(results), "events": results})


@app.route("/admin/judge-audit")
def admin_judge_audit():
    challenge_id = request.args.get("challenge_id")
    with get_db() as conn:
        if challenge_id:
            rows = conn.execute(
                "SELECT * FROM judge_audit WHERE challenge_id = ? ORDER BY judged_at DESC", (challenge_id,)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM judge_audit ORDER BY judged_at DESC LIMIT 200").fetchall()
    return jsonify({"entries": [dict(r) for r in rows]})


def _decode(value):
    """redis-py returns bytes for stream/consumer-group fields since this
    client isn't opened with decode_responses; jsonify can't serialize bytes."""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, dict):
        return {_decode(k): _decode(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_decode(v) for v in value]
    return value


@app.route("/admin/stream-health")
def admin_stream_health():
    try:
        length = _redis_client.xlen(STREAM_NAME)
        pending = _redis_client.xpending(STREAM_NAME, GROUP_NAME)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    return jsonify({"stream_length": length, "pending": _decode(pending)})


if __name__ == "__main__":
    init_db()
    consumer_thread = threading.Thread(target=consume_loop, daemon=True)
    consumer_thread.start()
    app.run(host="0.0.0.0", port=5095)
