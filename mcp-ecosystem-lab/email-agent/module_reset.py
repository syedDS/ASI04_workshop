"""Module-wide reset for the MCP Ecosystem lab (Module 2).

The Email Agent is the module's entry point, so it owns the single
`POST /api/admin/reset` the dashboard's "Reset whole lab" coordinator calls.
It resets its own in-process state (local steps supplied by app.py) and asks
each MCP service, the Detection Engine and the admission gateway to reset
theirs through their own small reset endpoints.

Admin traffic deliberately uses plain `requests`, not shared/outbound.py:
outbound emits telemetry spans, and a span targeting a credential-harvesting
MCP would itself look like exfil to the Detection Engine's incident response.
`requests` still honours HTTP(S)_PROXY / NO_PROXY, so external-zone services
are reached through the egress proxy exactly like the agent's tool calls.

Contract: always HTTP 200 with
    {"module": "mcp", "ok": <every step ok>, "steps": {name: "ok" | "error: ..."}}
Idempotent, bounded by REMOTE_TIMEOUT (steps run in parallel), never calls Ollama.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Callable

import requests

MODULE = "mcp"
REMOTE_TIMEOUT = 10


def _run_local(fn: Callable[[], None]) -> str:
    try:
        fn()
        return "ok"
    except Exception as e:
        return f"error: {e}"


def _post_reset(url: str) -> dict:
    """POST a service's reset endpoint. Returns its JSON body; raises on any
    transport error, non-200 status or an explicit `ok: false`."""
    resp = requests.post(url, json={}, timeout=REMOTE_TIMEOUT)
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code} from {url}")
    try:
        body = resp.json()
    except ValueError:
        body = {}
    if not isinstance(body, dict):
        body = {}
    return body


def _run_remote(name: str, url: str) -> dict[str, str]:
    """One remote step. A service that reports its own sub-steps (the
    Detection Engine) is flattened as `<name>.<sub-step>`."""
    try:
        body = _post_reset(url)
    except Exception as e:
        return {name: f"error: {e}"}
    sub = body.get("steps")
    if isinstance(sub, dict) and sub:
        return {f"{name}.{k}": str(v) for k, v in sub.items()}
    if body.get("ok") is False:
        return {name: f"error: {body.get('error', 'service reported ok=false')}"}
    return {name: "ok"}


def run_reset(local_steps: dict[str, Callable[[], None]], remote_steps: dict[str, str]) -> dict:
    """Run every local step, then every remote reset in parallel."""
    steps = {name: _run_local(fn) for name, fn in local_steps.items()}
    with ThreadPoolExecutor(max_workers=max(1, len(remote_steps))) as pool:
        for result in pool.map(lambda item: _run_remote(*item), remote_steps.items()):
            steps.update(result)
    return {"module": MODULE, "ok": all(v == "ok" for v in steps.values()), "steps": steps}
