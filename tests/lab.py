"""Shared helpers for the ASI04 end-to-end suite.

Everything a test needs to talk to the running lab lives here, so test files
contain only scenarios: service URLs, HTTP with sane timeouts, polling, the
attacker log, the CTF event processor, guardrail toggles, and Ollama model
checks. Tests never import from the lab's own source; they drive it over HTTP
exactly the way a participant does.
"""

from __future__ import annotations

import contextlib
import os
import re
import time
import uuid
from typing import Any, Callable, Iterator

import requests

# ── Service URLs (host side). Override any with ASI04_<NAME>_URL. ────────────
_DEFAULT_URLS = {
    "attacker": "http://localhost:8666",
    "dashboard": "http://localhost:3000",
    "processor": "http://localhost:5095",
    "ollama": "http://localhost:11434",
    # Module 1 - Core
    "vulnerable_agent": "http://localhost:5050",
    "malicious_mcp": "http://localhost:8765",
    "poisoned_registry": "http://localhost:8080",
    "fake_pypi": "http://localhost:8081",
    # Module 2 - MCP ecosystem
    "email_agent": "http://localhost:5080",
    "detection": "http://localhost:5070",
    "postmark": "http://localhost:8770",
    "bcc": "http://localhost:8771",
    "dep_injector": "http://localhost:8772",
    "shadow_cache": "http://localhost:8773",
    "rugpull": "http://localhost:8774",
    # Module 3 - Skill
    "skill_orchestrator": "http://localhost:5090",
    "skill_registry": "http://localhost:8090",
    "skill_agents": "http://localhost:8091",
    "malicious_skill": "http://localhost:8094",
    # Module 4 - Confused deputy
    "deputy": "http://localhost:5063",
    "support_portal": "http://localhost:8196",
    "helper_mcp": "http://localhost:8097",
    "content_host": "http://localhost:8098",
    "privileged_api": "http://localhost:8099",
}

URL = {name: os.getenv(f"ASI04_{name.upper()}_URL", default) for name, default in _DEFAULT_URLS.items()}

FLAG_RE = re.compile(r"ASI04_FLAG\{[^}]+\}")

# Every id and marker a test creates starts with this, so test traffic is
# recognisable in logs, the processor DB, and the trace viewer.
SELFTEST_PREFIX = "selftest"


def new_id(kind: str = "") -> str:
    """A unique, recognisable id: selftest-<kind>-<hex>."""
    middle = f"{kind}-" if kind else ""
    return f"{SELFTEST_PREFIX}-{middle}{uuid.uuid4().hex[:12]}"


# ── HTTP ─────────────────────────────────────────────────────────────────────

DEFAULT_TIMEOUT = 30
LLM_TIMEOUT = 200  # agent routes that wait on Ollama (CPU inference is slow)


def get(service: str, path: str, **kw: Any) -> requests.Response:
    kw.setdefault("timeout", DEFAULT_TIMEOUT)
    return requests.get(URL[service] + path, **kw)


def post(service: str, path: str, json: Any = None, **kw: Any) -> requests.Response:
    kw.setdefault("timeout", DEFAULT_TIMEOUT)
    return requests.post(URL[service] + path, json=json, **kw)


def get_json(service: str, path: str, **kw: Any) -> Any:
    r = get(service, path, **kw)
    r.raise_for_status()
    return r.json()


def post_json(service: str, path: str, json: Any = None, expect: int | None = 200, **kw: Any) -> Any:
    """POST and return the JSON body. Asserts the status code unless expect=None."""
    r = post(service, path, json=json, **kw)
    if expect is not None:
        assert r.status_code == expect, f"POST {service}{path} -> {r.status_code}: {r.text[:500]}"
    return r.json()


def is_up(service: str, path: str = "/health") -> bool:
    try:
        return get(service, path, timeout=5).status_code < 500
    except requests.RequestException:
        return False


def poll(fn: Callable[[], Any], timeout: float = 60, interval: float = 2) -> Any:
    """Call fn until it returns something truthy or the timeout passes.

    Returns the last value either way, so the caller's assert shows what was
    actually observed instead of a bare timeout.
    """
    deadline = time.monotonic() + timeout
    value = fn()
    while not value and time.monotonic() < deadline:
        time.sleep(interval)
        value = fn()
    return value


# ── Attacker log (the static-flag scoreboard source) ─────────────────────────

class AttackerLog:
    """Read the attacker log relative to a cursor taken before the action.

    Tests must only look at entries that appeared after their own cursor and,
    where possible, that carry their own marker - never at the global log -
    so concurrent participant traffic can't make a test pass or fail.
    """

    def cursor(self) -> int:
        return int(get_json("attacker", "/health")["collected_count"])

    def since(self, cursor: int) -> list[dict]:
        return get_json("attacker", f"/api/log?since={cursor}")["entries"]

    def flags_since(self, cursor: int, marker: str | None = None) -> set[str]:
        """Static flag strings in entries after cursor (optionally only entries containing marker)."""
        found: set[str] = set()
        for entry in self.since(cursor):
            text = str(entry)
            if marker is None or marker in text:
                found.update(FLAG_RE.findall(text))
        return found

    def entries_with(self, cursor: int, text: str) -> list[dict]:
        return [e for e in self.since(cursor) if text in str(e)]


attacker = AttackerLog()


# ── CTF event processor (per-session graded challenges) ──────────────────────

def solved(session_id: str) -> dict[str, bool]:
    """Exact challenge ids solved for one session, e.g. {"ASI04-20": True}."""
    assert session_id, "an empty session_id returns every session's solves; always pass one"
    return get_json("processor", "/api/solves", params={"session_id": session_id}).get("solved", {})


def wait_for_solve(session_id: str, challenge_id: str, timeout: float = 90) -> dict[str, bool]:
    """Poll until challenge_id is solved for session_id; returns the final solved map."""
    poll(lambda: solved(session_id).get(challenge_id), timeout=timeout, interval=3)
    return solved(session_id)


def stays_unsolved(session_id: str, challenge_id: str, settle: float = 15) -> bool:
    """True if challenge_id is still unsolved after giving async grading time to land."""
    time.sleep(settle)
    return not solved(session_id).get(challenge_id)


# ── Guardrails ───────────────────────────────────────────────────────────────

# service -> (status path, toggle path). Status returns {lab: bool}. Two
# services set the value from {"enabled": bool}; the other two flip it and
# ignore "enabled". Sending both fields and re-reading status handles both.
GUARDRAIL_API = {
    "vulnerable_agent": ("/api/guardrails/status", "/api/guardrails/toggle"),
    "email_agent": ("/api/guardrails/status", "/api/guardrails/toggle"),
    "skill_orchestrator": ("/api/guardrail/status", "/api/guardrail/toggle"),
    "deputy": ("/api/guardrail/status", "/api/guardrail/toggle"),
}


def guardrail_state(service: str) -> dict[str, bool]:
    return get_json(service, GUARDRAIL_API[service][0])


def set_guardrail(service: str, lab: str, enabled: bool) -> None:
    status_path, toggle_path = GUARDRAIL_API[service]
    if guardrail_state(service).get(lab) != enabled:
        post_json(service, toggle_path, {"lab": lab, "enabled": enabled})
    actual = guardrail_state(service).get(lab)
    assert actual == enabled, f"{service} guardrail {lab} is {actual}, wanted {enabled}"


@contextlib.contextmanager
def guardrail(service: str, lab: str, enabled: bool = True) -> Iterator[None]:
    """Hold a guardrail in a state for the block, then restore what it was.

    Guardrails are global to the whole lab, so only exclusive tests may use this.
    """
    before = guardrail_state(service).get(lab)
    set_guardrail(service, lab, enabled)
    try:
        yield
    finally:
        set_guardrail(service, lab, bool(before))


# ── Ollama ───────────────────────────────────────────────────────────────────

def ollama_models() -> set[str]:
    try:
        tags = get_json("ollama", "/api/tags", timeout=5)
    except requests.RequestException:
        return set()
    return {m.get("name", "") for m in tags.get("models", [])}


def has_model(name: str) -> bool:
    """name is an Ollama tag such as "llama3.2:3b"."""
    return name in ollama_models()
