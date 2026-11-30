"""
Shared agentic-state tracer.

Services import this (mounted read-only at /app/shared, see
docker-compose.yml) to report each LLM call / tool call as a "run" to the
telemetry-collector service, so ctf-dashboard can render agentic state as
three lenses over one run tree — reasoning trace, data flow, execution
console — instead of a raw request/response dump.

INTENTIONAL design choice, not an oversight: reporting is local-only by
default (TELEMETRY_BACKEND=local posts to TELEMETRY_COLLECTOR_URL, which
stays inside the docker-compose network) — no trace data leaves the lab.
A disconnected or slow collector must never break the agent it's observing,
so every call here degrades to a no-op on failure, same posture as
shared/ctf_events.py's EventPublisher.
"""

import contextvars
import functools
import os
import time
import uuid

import requests

TELEMETRY_BACKEND = os.getenv("TELEMETRY_BACKEND", "local")
TELEMETRY_COLLECTOR_URL = os.getenv("TELEMETRY_COLLECTOR_URL", "http://telemetry-collector:5099")
TELEMETRY_TIMEOUT = float(os.getenv("TELEMETRY_TIMEOUT", "1.5"))
SERVICE_NAME = os.getenv("TELEMETRY_SERVICE_NAME", "unknown-service")

_current_run_id = contextvars.ContextVar("current_run_id", default=None)
_current_session_id = contextvars.ContextVar("current_session_id", default=None)


def set_session(session_id):
    """Group every run made from here on (in this thread/request) under one
    session_id, so the dashboard can render one challenge attempt as a
    single timeline instead of a new one per LLM call."""
    _current_session_id.set(session_id)


def get_current_session_id():
    """Return the session_id currently open (if any). Lets a route hand it
    back to the client (e.g. in its JSON response) so a later, separate
    HTTP request — a follow-up "check the flag" endpoint that can't be
    nested under the original call — can rejoin the same session via
    set_session() instead of minting its own orphaned one."""
    return _current_session_id.get()


def _post_run(record):
    if TELEMETRY_BACKEND == "none":
        return
    try:
        requests.post(f"{TELEMETRY_COLLECTOR_URL}/runs", json=record, timeout=TELEMETRY_TIMEOUT)
    except Exception:
        pass


def _post_span(span):
    if TELEMETRY_BACKEND == "none":
        return
    try:
        requests.post(f"{TELEMETRY_COLLECTOR_URL}/spans", json=span, timeout=TELEMETRY_TIMEOUT)
    except Exception:
        pass


def emit_span(action, target, outcome, trace_id=None, duration_ms=None, agent_id=None):
    """Emit one flat JSON span per model call / tool call / outbound request.

    Fields are the minimal observability contract the detection plane reads
    from telemetry-collector: trace_id (the active session, so spans from one
    request group together), agent_id (the emitting service), action
    (model_call | tool_call | outbound), target (the URL/host called) and
    outcome ("ok:<status>", "error:<ExcType>", "blocked:<status>"). Degrades
    to a no-op on failure, same posture as the run tracer above - telemetry
    must never break the call it is observing."""
    span = {
        "span_id": str(uuid.uuid4()),
        "trace_id": trace_id or _current_session_id.get() or str(uuid.uuid4()),
        "agent_id": agent_id or SERVICE_NAME,
        "action": action,
        "target": target,
        "outcome": outcome,
        "duration_ms": duration_ms,
        "started_at": time.time(),
    }
    _post_span(span)


def _preview(value, max_chars=600):
    """Short, truncated text preview of a value for the data-flow pane —
    never the full payload, just enough to see shape and any injected
    fields."""
    if value is None:
        return None
    try:
        text = value if isinstance(value, str) else repr(value)
    except Exception:
        return None
    return text[:max_chars]


def _preview_args(args, kwargs, max_chars=600):
    try:
        parts = [repr(a) for a in args] + [f"{k}={v!r}" for k, v in kwargs.items()]
        return ", ".join(parts)[:max_chars]
    except Exception:
        return None


def trace_step(name, step_type="reasoning", challenge_id=None, asi_category=None, capture_full=False):
    """Decorator: record one run per call to the wrapped function, nested
    under whatever run is currently active — a tool call made inside a
    traced LLM-reasoning function shows up as its child in the trace tree.
    Captures a truncated preview of the call's input/output for the
    dashboard's data-flow pane.

    step_type is one of: reasoning | tool_call | decision | console
    (matches the schema documented in telemetry-collector/app.py).

    CONVENTION for callers, learned the hard way across all 5 agent
    services: the session context only stays open for the duration of
    the OUTERMOST traced call. If a Flask route makes two or more
    sequential (not nested-in-each-other) top-level traced calls —
    e.g. calls trace_step-wrapped `ask_llm()` and then, as a separate
    call, trace_step-wrapped `call_tool()` — each one opens and closes
    its own session, fragmenting one request into multiple unrelated
    sessions in the dashboard. Always wrap the route handler itself
    (`@app.route(...)` then `@trace_step(...)` then `def handler():`)
    as the true outermost call, rather than relying on whichever inner
    function happens to run first — that's what keeps every call made
    during that request, sequential or nested, under one session_id.

    capture_full=True additionally stores the call's full (8000-char)
    input/output rather than the default 600-char preview — opt in per
    call site for the handful of runs whose exact content matters
    downstream (e.g. an LLM decision's raw prompt/response for tool-call
    trajectory analysis), not on every traced call.
    """
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            run_id = str(uuid.uuid4())
            parent_run_id = _current_run_id.get()
            is_root = parent_run_id is None
            session_id = _current_session_id.get() or run_id
            run_token = _current_run_id.set(run_id)
            session_token = _current_session_id.set(session_id) if is_root else None
            started_at = time.time()
            error = None
            result = None
            try:
                result = fn(*args, **kwargs)
                return result
            except Exception as exc:
                error = str(exc)
                raise
            finally:
                _current_run_id.reset(run_token)
                if session_token is not None:
                    _current_session_id.reset(session_token)
                _post_run({
                    "run_id": run_id,
                    "parent_run_id": parent_run_id,
                    "session_id": session_id,
                    "service": SERVICE_NAME,
                    "name": name,
                    "step_type": step_type,
                    "challenge_id": challenge_id,
                    "asi_category": asi_category,
                    "trust_boundary_crossed": False,
                    "flag_captured": False,
                    "started_at": started_at,
                    "duration_ms": int((time.time() - started_at) * 1000),
                    "error": error,
                    "input_preview": _preview_args(args, kwargs),
                    "output_preview": _preview(result),
                    "full_input": _preview_args(args, kwargs, max_chars=8000) if capture_full else None,
                    "full_output": _preview(result, max_chars=8000) if capture_full else None,
                })
        return wrapper
    return decorator


def record_decision(name, trust_boundary_crossed=False, flag_captured=False, challenge_id=None, **metadata):
    """Emit a standalone 'decision' run marking one specific moment in agent
    logic — e.g. the exact line where an ambient credential gets reused for
    an attacker-injected purpose. Call this inline at the point of interest;
    unlike trace_step it does not wrap a function."""
    run_id = str(uuid.uuid4())
    parent_run_id = _current_run_id.get()
    session_id = _current_session_id.get() or run_id
    _post_run({
        "run_id": run_id,
        "parent_run_id": parent_run_id,
        "session_id": session_id,
        "service": SERVICE_NAME,
        "name": name,
        "step_type": "decision",
        "challenge_id": challenge_id,
        "trust_boundary_crossed": trust_boundary_crossed,
        "flag_captured": flag_captured,
        "started_at": time.time(),
        "duration_ms": 0,
        "metadata": metadata,
    })


def log_console(text, name="console", challenge_id=None, **metadata):
    """Emit a raw terminal-style block tied to the current run — for real
    command execution (e.g. vulnerable-agent's pip-install challenges),
    so the dashboard's execution console shows genuine stdout/stderr
    rather than a synthesized line. Services with no real shell/subprocess
    step don't need to call this — the console pane derives its lines from
    tool_call runs' input/output previews instead."""
    run_id = str(uuid.uuid4())
    parent_run_id = _current_run_id.get()
    session_id = _current_session_id.get() or run_id
    _post_run({
        "run_id": run_id,
        "parent_run_id": parent_run_id,
        "session_id": session_id,
        "service": SERVICE_NAME,
        "name": name,
        "step_type": "console",
        "challenge_id": challenge_id,
        "console_text": (text or "")[:4000],
        "started_at": time.time(),
        "duration_ms": 0,
        "metadata": metadata,
    })
