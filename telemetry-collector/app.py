"""
ASI04 Lab - Telemetry Collector

Single-writer ingestion point for agentic-state traces reported by the
lab's 5 LLM-backed agent services (shared/telemetry.py's trace_step /
record_decision). Owns one local SQLite file inside its own container —
by centralizing writes here instead of a shared volume, no two containers
ever touch the same SQLite file, so there's no cross-container file-lock
contention. See infrastructure.md for the Option A vs B rationale.

Runs form a tree via parent_run_id, grouped into one timeline per
session_id. ctf-dashboard reads that tree back through GET /runs/<session_id>
to render agent state as a step-by-step view instead of a JSON dump.
"""

import json
import os
import sqlite3
import time
import uuid

from flask import Flask, jsonify, request

app = Flask(__name__)

DB_PATH = os.getenv("TELEMETRY_DB_PATH", "/data/telemetry.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    parent_run_id TEXT,
    session_id TEXT,
    service TEXT,
    name TEXT,
    step_type TEXT,
    challenge_id TEXT,
    asi_category TEXT,
    trust_boundary_crossed INTEGER,
    flag_captured INTEGER,
    started_at REAL,
    duration_ms INTEGER,
    error TEXT,
    input_preview TEXT,
    output_preview TEXT,
    console_text TEXT,
    metadata TEXT,
    received_at REAL
);
CREATE INDEX IF NOT EXISTS idx_runs_session ON runs(session_id);
CREATE INDEX IF NOT EXISTS idx_runs_challenge ON runs(challenge_id);

CREATE TABLE IF NOT EXISTS spans (
    span_id TEXT PRIMARY KEY,
    trace_id TEXT,
    agent_id TEXT,
    action TEXT,
    target TEXT,
    outcome TEXT,
    duration_ms INTEGER,
    started_at REAL,
    received_at REAL
);
CREATE INDEX IF NOT EXISTS idx_spans_agent ON spans(agent_id);
CREATE INDEX IF NOT EXISTS idx_spans_started ON spans(started_at);
"""


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# Columns added after the table already shipped in a running volume — plain
# CREATE TABLE IF NOT EXISTS is a no-op against an existing table, so any
# column added here after first release needs a migration entry too.
MIGRATED_COLUMNS = {
    "input_preview": "TEXT",
    "output_preview": "TEXT",
    "console_text": "TEXT",
    "full_input": "TEXT",
    "full_output": "TEXT",
}


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_db()
    conn.executescript(SCHEMA)
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(runs)").fetchall()}
    for column, col_type in MIGRATED_COLUMNS.items():
        if column not in existing:
            conn.execute(f"ALTER TABLE runs ADD COLUMN {column} {col_type}")
    conn.commit()
    conn.close()


def _json_or_none(value):
    if value is None:
        return None
    try:
        return json.dumps(value)
    except Exception:
        return str(value)


@app.route("/runs", methods=["POST"])
def ingest_run():
    record = request.get_json(force=True, silent=True) or {}
    conn = get_db()
    conn.execute(
        """INSERT OR REPLACE INTO runs
           (run_id, parent_run_id, session_id, service, name, step_type,
            challenge_id, asi_category, trust_boundary_crossed, flag_captured,
            started_at, duration_ms, error, input_preview, output_preview,
            console_text, full_input, full_output, metadata, received_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            record.get("run_id") or str(uuid.uuid4()),
            record.get("parent_run_id"),
            record.get("session_id"),
            record.get("service"),
            record.get("name"),
            record.get("step_type"),
            record.get("challenge_id"),
            record.get("asi_category"),
            int(bool(record.get("trust_boundary_crossed"))),
            int(bool(record.get("flag_captured"))),
            record.get("started_at"),
            record.get("duration_ms"),
            record.get("error"),
            record.get("input_preview"),
            record.get("output_preview"),
            record.get("console_text"),
            record.get("full_input"),
            record.get("full_output"),
            _json_or_none(record.get("metadata")),
            time.time(),
        ),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True}), 201


@app.route("/sessions", methods=["GET"])
def list_sessions():
    """Recently-active sessions, for the dashboard's session picker."""
    since = time.time() - float(request.args.get("window_seconds", 900))
    conn = get_db()
    rows = conn.execute(
        """SELECT session_id,
                  MAX(started_at) AS last_activity,
                  MIN(started_at) AS first_activity,
                  COUNT(*) AS run_count,
                  GROUP_CONCAT(DISTINCT service) AS services,
                  GROUP_CONCAT(DISTINCT challenge_id) AS challenge_ids,
                  MAX(flag_captured) AS flag_captured
           FROM runs
           WHERE started_at >= ?
           GROUP BY session_id
           ORDER BY last_activity DESC
           LIMIT 50""",
        (since,),
    ).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])


@app.route("/runs/<session_id>", methods=["GET"])
def get_session_runs(session_id):
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM runs WHERE session_id = ? ORDER BY started_at ASC",
        (session_id,),
    ).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])


@app.route("/runs", methods=["GET"])
def list_runs():
    challenge_id = request.args.get("challenge_id")
    service = request.args.get("service")
    query = "SELECT * FROM runs WHERE 1=1"
    params = []
    if challenge_id:
        query += " AND challenge_id = ?"
        params.append(challenge_id)
    if service:
        query += " AND service = ?"
        params.append(service)
    query += " ORDER BY started_at DESC LIMIT 200"
    conn = get_db()
    rows = conn.execute(query, params).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])


@app.route("/spans", methods=["POST"])
def ingest_span():
    """One flat span per model call / tool call / outbound request
    (shared/telemetry.py:emit_span). The detection plane reads these back via
    GET /spans for cross-module anomaly analysis."""
    s = request.get_json(force=True, silent=True) or {}
    conn = get_db()
    conn.execute(
        """INSERT OR REPLACE INTO spans
           (span_id, trace_id, agent_id, action, target, outcome,
            duration_ms, started_at, received_at)
           VALUES (?,?,?,?,?,?,?,?,?)""",
        (
            s.get("span_id") or str(uuid.uuid4()),
            s.get("trace_id"),
            s.get("agent_id"),
            s.get("action"),
            s.get("target"),
            s.get("outcome"),
            s.get("duration_ms"),
            s.get("started_at"),
            time.time(),
        ),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True}), 201


@app.route("/spans", methods=["GET"])
def list_spans():
    """Recent spans, newest first. Filters: agent_id, action, trace_id, and
    window_seconds (default 1h). Used by the Detection Engine to analyze all
    four modules from one source."""
    since = time.time() - float(request.args.get("window_seconds", 3600))
    agent_id = request.args.get("agent_id")
    action = request.args.get("action")
    trace_id = request.args.get("trace_id")
    query = "SELECT * FROM spans WHERE started_at >= ?"
    params = [since]
    if agent_id:
        query += " AND agent_id = ?"
        params.append(agent_id)
    if action:
        query += " AND action = ?"
        params.append(action)
    if trace_id:
        query += " AND trace_id = ?"
        params.append(trace_id)
    query += " ORDER BY started_at DESC LIMIT 1000"
    conn = get_db()
    rows = conn.execute(query, params).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])


@app.route("/admin/reset", methods=["POST"])
def admin_reset():
    """Whole-lab reset (called by the CTF Dashboard's coordinator): clears
    every trace run and span, so the Agent Trace Viewer starts empty. The lab
    runs on one participant's own machine, so all sessions are theirs."""
    try:
        conn = get_db()
        conn.execute("DELETE FROM runs")
        conn.execute("DELETE FROM spans")
        conn.commit()
        conn.close()
        return jsonify({"service": "telemetry-collector", "ok": True, "steps": {"runs_and_spans": "ok"}})
    except Exception as e:
        return jsonify({"service": "telemetry-collector", "ok": False, "steps": {"runs_and_spans": f"error: {e}"}}), 500


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5099")))
