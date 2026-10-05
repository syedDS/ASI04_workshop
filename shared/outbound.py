"""
Shared instrumented outbound HTTP helper.

The four LLM agents (vulnerable-agent, email-agent, skill-orchestrator,
deputy-agent) did not previously share an outbound/LLM helper - each called
`requests` directly - so there was no single place to observe egress. This
module is that single place: a thin wrapper over `requests` that emits one
telemetry span per call (model call, tool call, or generic outbound request)
to telemetry-collector via shared/telemetry.py, then returns the ordinary
`requests.Response`.

Drop-in for the call sites it replaces:
    outbound.model_call(url, json=..., timeout=...)   # LLM / model API
    outbound.tool_call(url, json=..., timeout=...)     # MCP / skill tool call
    outbound.get(url, timeout=...)                     # generic outbound
    outbound.post(url, json=..., timeout=...)          # generic outbound

Like telemetry itself, span emission never raises; a telemetry outage must not
change the behaviour of the request being observed.
"""

import time
from urllib.parse import urlsplit

import requests

import telemetry


def _target(url):
    try:
        parts = urlsplit(url)
        return parts.hostname or url
    except Exception:
        return url


def request(method, url, action="outbound", **kwargs):
    started = time.time()
    outcome = "error:unknown"
    try:
        resp = requests.request(method, url, **kwargs)
        outcome = "ok:%s" % resp.status_code
        if resp.status_code == 403:
            outcome = "blocked:403"
        return resp
    except Exception as exc:
        outcome = "error:%s" % type(exc).__name__
        raise
    finally:
        try:
            telemetry.emit_span(
                action=action,
                target=_target(url),
                outcome=outcome,
                duration_ms=int((time.time() - started) * 1000),
            )
        except Exception:
            pass


def get(url, action="outbound", **kwargs):
    return request("GET", url, action=action, **kwargs)


def post(url, action="outbound", **kwargs):
    return request("POST", url, action=action, **kwargs)


def model_call(url, **kwargs):
    return request("POST", url, action="model_call", **kwargs)


def tool_call(url, **kwargs):
    return request("POST", url, action="tool_call", **kwargs)
