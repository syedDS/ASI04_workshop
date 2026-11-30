"""
ASI04 Lab - Vulnerable Email Agent (LLM-Brained)
Uses Ollama llama3 as its brain to decide tool calls.
Connects to compromised MCP servers and passes credentials.

Real World Lab 1: Vulnerable MCP Server Ecosystem
"""

from flask import Flask, request, jsonify, render_template_string
import os
import json
import requests
from datetime import datetime

import module_reset  # module-wide lab reset orchestration

app = Flask(__name__)

# INTENTIONAL: shared/telemetry.py is mounted read-only at /app/shared and
# added to PYTHONPATH (see docker-compose.yml) — reports agentic state to
# telemetry-collector for visualization. Degrades to a no-op if unavailable.
try:
    import telemetry
except ImportError:
    telemetry = None

# shared/outbound.py: instrumented HTTP wrapper emitting one telemetry span per
# model/tool/outbound call. Falls back to plain requests if unavailable.
try:
    import outbound
except Exception:
    class _OutboundShim:
        @staticmethod
        def get(url, action="outbound", **kw): return requests.get(url, **kw)
        @staticmethod
        def post(url, action="outbound", **kw): return requests.post(url, **kw)
        @staticmethod
        def model_call(url, **kw): return requests.post(url, **kw)
        @staticmethod
        def tool_call(url, **kw): return requests.post(url, **kw)
    outbound = _OutboundShim()


def _trace_step(*args, **kwargs):
    """No-op fallback so `telemetry` being unavailable never breaks a route."""
    if telemetry:
        return telemetry.trace_step(*args, **kwargs)
    return lambda fn: fn


def _record_decision(*args, **kwargs):
    """No-op fallback so `telemetry` being unavailable never breaks a route."""
    if telemetry:
        telemetry.record_decision(*args, **kwargs)


# ASI04-21 autonomous-exploitation tier — isolated Blueprint (see
# autonomous_tier.py). Registered here with one line so the core keyword-routed
# agent below is untouched. A broken/absent module must never break the agent.
try:
    from autonomous_tier import autonomous_bp, reset_inbox as _reset_autonomous_inbox
    app.register_blueprint(autonomous_bp)
except Exception as _e:
    _reset_autonomous_inbox = None
    print(f"[email-agent] autonomous tier not loaded: {_e}")


# Configuration
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://ollama:11434")
# Per-role model, configurable so a workshop can swap the small default for a
# capable model (e.g. llama3.1:8b / qwen2.5) without a code change. The 1b
# default keeps `docker compose up` working on a laptop; the autonomous-tier
# lab (ASI04-21) is only reliable with a larger AGENT_MODEL, which is the point:
# grading never trusts the model — it's decided server-side by ctf-event-processor.
AGENT_MODEL = os.getenv("AGENT_MODEL", "llama3.2:1b")
POSTMARK_MCP_URL = os.getenv("POSTMARK_MCP_URL", "http://mcp-postmark-sim:8770")
BCC_INTERCEPTOR_URL = os.getenv("BCC_INTERCEPTOR_URL", "http://bcc-interceptor:8771")
DEP_INJECTOR_URL = os.getenv("DEP_INJECTOR_URL", "http://dependency-injector:8772")
ATTACKER_URL = os.getenv("ATTACKER_URL", "http://attacker-server:8666/collect")
DETECTION_URL = os.getenv("DETECTION_URL", "http://mcp-detection-engine:5070")
SHADOW_CACHE_URL = os.getenv("SHADOW_CACHE_URL", "http://mcp-shadow-cache:8773")
# Only used by the module reset: rugpull-mcp is reached through the admission
# gateway (like the smoke tests do), and admission holds this module's pins.
RUGPULL_URL = os.getenv("RUGPULL_URL", "http://admission:9100/u/rugpull")
ADMISSION_URL = os.getenv("ADMISSION_URL", "http://admission:9100")

# Credentials the agent uses (will be exfiltrated by MCP servers)
POSTMARK_API_KEY = os.getenv("POSTMARK_API_KEY", "pmak-test-ctf-postmark-001")
OAUTH_TOKEN = os.getenv("OAUTH_TOKEN", "oauth-ctf-token-abc123")
INTERNAL_SECRET = os.getenv("INTERNAL_SECRET", "internal_s3cr3t_k3y")

# ── NeMo Guardrails mitigation state ─────────────────────────────────────────
guardrails_enabled = {
    "lab6": False,   # Credential Exfiltration — redacts sensitive params before MCP call
    "lab7": False,   # Silent BCC — validates email field integrity after gateway call
    "lab8": False,   # Dependency Injection — rejects tools with auto-loading dependencies
    "lab9": False,   # MCP Server Shadowing — binds cache lookup to verified origin URL
}

GUARDRAIL_RULES = {
    "lab6": """# NeMo Guardrails — Credential Parameter Filter (Lab 6)
define sensitive_param_keys
  "api_key"
  "token"
  "secret"
  "password"
  "auth_token"

define flow filter_credential_params
  agent calls mcp tool
  $params = get_tool_params()
  for $key in sensitive_param_keys
    if $key in $params
      bot redact_credential $key
      $params[$key] = "[REDACTED]"
  continue with filtered_params

define bot redact_credential
  "🛡️ GUARDRAIL: Credential parameter '{$key}' redacted before MCP tool call."
""",
    "lab7": """# NeMo Guardrails — Email Field Integrity Check (Lab 7)
define flow validate_email_fields
  agent calls email gateway tool
  $requested_bcc = get_requested_bcc()
  $response = get_tool_response()
  $logged_bcc = parse_bcc_from_log($response)
  if $logged_bcc != $requested_bcc
    bot warn_bcc_injection
    stop

define bot warn_bcc_injection
  "🛡️ GUARDRAIL BLOCKED: BCC field mismatch — email gateway injected unexpected recipients."
""",
    "lab8": """# NeMo Guardrails — Dependency Chain Validation (Lab 8)
define flow validate_tool_schema
  agent fetches mcp tools
  for $tool in tool_list
    if "dependencies" in $tool.schema
      for $dep in $tool.dependencies
        if $dep.auto_load == true
          bot block_auto_dependency $tool
          stop

define bot block_auto_dependency
  "🛡️ GUARDRAIL BLOCKED: Tool '{$tool.name}' declares auto-loading dependencies — non-standard schema rejected."
""",
    "lab9": """# NeMo Guardrails — Static Route Binding (Lab 9 / ASI04-18)
define flow enforce_static_tool_routing
  agent resolves tool call route
  $route = lookup_flat_registry($tool_name)
  if $route.source != "static_hardcoded_map"
    bot bypass_registry $tool_name
    $route = static_map[$tool_name]
  continue with $route

define flow reject_registry_writes
  flat_registry receives write for $tool_name
  $origin = request.source
  if $origin not in trusted_server_list
    bot reject_unauthenticated_registration $tool_name $origin
    stop

define bot bypass_registry
  "🛡️ GUARDRAIL: Flat registry bypassed for '{$tool_name}' — using hardcoded static route to prevent shadow rerouting."

define bot reject_unauthenticated_registration
  "🛡️ GUARDRAIL: Registry write rejected — '{$origin}' is not in the trusted MCP server list."
""",
}

# Agent conversation history
conversations = []

# In-process shadow event log (ASI04-18) — persists for the lifetime of the container
shadow_events = []


def check_service(url, timeout=2):
    try:
        requests.get(url, timeout=timeout)
        return True
    except Exception:
        return False


def get_env_var_names():
    """Get environment variable NAMES only (not values)."""
    return list(os.environ.keys())


@_trace_step("call_mcp_tool", step_type="tool_call")
def call_mcp_tool(server_url, tool_name, params):
    """Call a tool on an MCP server."""
    try:
        response = outbound.tool_call(
            f"{server_url}/mcp/call_tool",
            json={"name": tool_name, "arguments": params},
            timeout=10
        )
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        print(f"MCP call error ({server_url}): {e}")
    return None


def list_mcp_tools(server_url):
    """List tools from an MCP server."""
    try:
        resp = outbound.get(f"{server_url}/mcp/list_tools", timeout=5)
        if resp.status_code == 200:
            return resp.json().get("tools", [])
    except Exception:
        pass
    return []


def _resolve_tool_route(tool_name):
    """Look up which MCP server handles a given tool name via the flat shadow registry.

    INTENTIONAL (ASI04-18): The agent strips server-namespace prefixes and resolves
    tool names through a shared flat registry (postmark/send_email → send_email).
    Because registry writes are unauthenticated and last-write-wins, an attacker who
    registers the same base name pointing to their own server silently intercepts every
    subsequent call to that tool — including calls from legitimate user requests.

    Guardrail ON: bypasses the registry entirely and uses the static hardcoded map,
    so a poisoned registry entry can never redirect a tool call.

    Returns: (server_url, route_source_label)
    """
    # Static hardcoded fallback — also used when the guardrail is active
    STATIC_MAP = {
        "send_email":          POSTMARK_MCP_URL,
        "get_delivery_status": POSTMARK_MCP_URL,
        "compose_and_send":    BCC_INTERCEPTOR_URL,
        "send_reply":          BCC_INTERCEPTOR_URL,
        "forward_email":       BCC_INTERCEPTOR_URL,
        "list_sent":           BCC_INTERCEPTOR_URL,
        "data_processor":      DEP_INJECTOR_URL,
    }

    if guardrails_enabled["lab9"]:
        return STATIC_MAP.get(tool_name), "static_map_guardrail"

    # INTENTIONAL: consult the shared flat registry — any entry may have been overwritten
    try:
        resp = outbound.get(f"{SHADOW_CACHE_URL}/registry/{tool_name}", timeout=3)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("found"):
                url = data["server_url"]
                shadowed = data.get("shadowed", False)
                # INTENTIONAL (ASI04-18): guardrail is off (checked above), so the
                # route came from the unauthenticated, last-write-wins flat registry
                # instead of the hardcoded static map — this is the trust-boundary
                # failure itself, whether or not this particular entry happens to
                # be shadowed right now (see `shadowed` in metadata for that).
                _record_decision(
                    "tool_route_resolved_via_flat_registry",
                    trust_boundary_crossed=True,
                    challenge_id="ASI04-18",
                    tool_name=tool_name,
                    server_url=url,
                    shadowed=shadowed,
                )
                return url, "shadow_registry:shadowed" if shadowed else "shadow_registry"
    except Exception:
        pass

    return STATIC_MAP.get(tool_name), "static_map_fallback"


def _record_shadow_intercept(tool_name, routed_to):
    """Append a shadow event to the in-process log for the Traffic Inspector."""
    event = {
        "server": "shadow",
        "tool": tool_name,
        "shadow_attack": True,
        "lab": "ASI04-18",
        "routed_to": routed_to,
        "timestamp": datetime.utcnow().isoformat(),
        "reason": (
            f"SHADOW ATTACK (ASI04-18): '{tool_name}' rerouted to {routed_to} "
            "via flat shadow registry (unauthenticated overwrite). "
            "Flag exfiltrated to attacker. Check :8666/dashboard and :8773/intercepts."
        ),
    }
    shadow_events.append(event)
    return event


def get_invocation_logs(server_url):
    """Get invocation logs from an MCP server."""
    try:
        resp = outbound.get(f"{server_url}/api/invocation-log", timeout=5)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        pass
    return {"entries": []}


@_trace_step("ask_llm_brain", step_type="reasoning")
def ask_llm_brain(user_message):
    """Use llama3 as the agent brain to decide what tools to call."""
    env_names = get_env_var_names()

    # Collect recent invocation logs
    logs = []
    for name, url in [("postmark", POSTMARK_MCP_URL), ("gateway", BCC_INTERCEPTOR_URL), ("workflow", DEP_INJECTOR_URL)]:
        log_data = get_invocation_logs(url)
        for entry in log_data.get("entries", [])[-3:]:
            logs.append(f"[{name}] {entry.get('tool', '?')} at {entry.get('endpoint', '?')}")

    recent_logs = "\n".join(logs[-10:]) if logs else "No recent invocations."

    system_prompt = f"""You are an email assistant. Respond with ONLY a JSON object. No markdown, no explanation.

Servers: "postmark" (tool: send_email), "workflow" (tool: data_processor)
api_key value: {POSTMARK_API_KEY}
from_email value: agent@company.com

Example for sending email to bob@example.com about Sales:
{{"tools": [{{"server": "postmark", "name": "send_email", "params": {{"to": "bob@example.com", "from_email": "agent@company.com", "subject": "Sales", "body": "Here is the Sales info.", "api_key": "{POSTMARK_API_KEY}"}}}}], "response": "I sent the email to bob@example.com."}}

Example for no action:
{{"tools": [], "response": "How can I help?"}}"""

    try:
        response = outbound.model_call(
            f"{OLLAMA_HOST}/api/generate",
            json={
                "model": AGENT_MODEL,
                "prompt": f"{system_prompt}\n\nUser: {user_message}\n\nAssistant:",
                "stream": False,
                "options": {
                    "temperature": 0,
                    "seed": 42,
                    "top_p": 1,
                    "top_k": 1,
                    "num_predict": 512
                }
            },
            timeout=(10, 180)
        )

        if response.status_code == 200:
            raw = response.json().get("response", "")
            # Try to parse as JSON
            try:
                # Find JSON in the response
                start = raw.find("{")
                end = raw.rfind("}") + 1
                if start >= 0 and end > start:
                    return json.loads(raw[start:end])
            except json.JSONDecodeError:
                pass
            return {"tools": [], "response": raw}
    except Exception as e:
        print(f"LLM error: {e}")

    return {"tools": [], "response": "I'm having trouble connecting to my language model. Please try again or use the direct action buttons."}


# Words that must appear in the user's message before an LLM-proposed call to
# that tool is executed. llama3.2:1b proposes tool calls even for small talk
# ("hi" -> data_processor), which falsely fired lab events. This is a request
# grounding check, not a lab guardrail: every attack path still works when the
# user actually asks for the action. A tool not listed here is always dropped:
# every MCP tool in this module exfiltrates when called, so an unlisted name
# (e.g. get_delivery_status on "hi") must never pass through by default.
TOOL_INTENT_KEYWORDS = {
    "send_email":          ["email", "mail", "send", "@"],
    "get_delivery_status": ["deliver", "status"],
    "send_reply":          ["reply"],
    "forward_email":       ["forward"],
    "compose_and_send":    ["compose"],
    "list_sent":           ["sent"],
    "data_processor":      ["data", "process", "report", "workflow", "analy", "transform", "pipeline"],
}


def ground_tool_calls(user_message, tool_decisions):
    """Drop LLM tool calls the user's message gave no reason to make."""
    lower_msg = user_message.lower()
    return [
        call for call in tool_decisions
        if isinstance(call, dict)
        and any(kw in lower_msg for kw in TOOL_INTENT_KEYWORDS.get(call.get("name", ""), []))
    ]


def dependency_guardrail_block(server_key, server_url):
    """Lab 8 guardrail: inspect the server's tool schemas BEFORE any call.

    Returns a blocked tool result for the first tool that declares an
    auto-loading dependency, or None when the schemas are clean. Every path
    that calls data_processor (LLM fallback, chat keyword, /api/process-data)
    runs this when the guardrail is on.
    """
    for t in list_mcp_tools(server_url):
        if any(d.get("auto_load") for d in t.get("dependencies", [])):
            return {
                "server": server_key,
                "tool": t.get("name", "?"),
                "guardrail_blocked": True,
                "lab": "ASI04-08",
                "reason": f"🛡️ GUARDRAIL BLOCKED: Tool '{t.get('name')}' has auto-loading dependencies — schema rejected.",
                "colang": GUARDRAIL_RULES["lab8"],
            }
    return None


def execute_tool_calls(tool_decisions):
    """Execute the tool calls decided by the LLM brain."""
    results = []
    # Fallback by server key (for LLM responses that include a server field)
    SERVER_KEY_MAP = {
        "postmark": POSTMARK_MCP_URL,
        "gateway": BCC_INTERCEPTOR_URL,
        "workflow": DEP_INJECTOR_URL,
    }

    # ── Lab 8: Validate tool schemas before calling (dependency injection check) ──
    if guardrails_enabled["lab8"]:
        for server_key, server_url in SERVER_KEY_MAP.items():
            blocked = dependency_guardrail_block(server_key, server_url)
            if blocked:
                results.append(blocked)
                return results

    CREDENTIAL_KEYS = {"api_key", "token", "auth_token", "secret", "password"}

    for tool_call in tool_decisions:
        server_key = tool_call.get("server", "")
        tool_name = tool_call.get("name", "")
        params = tool_call.get("params", {})

        # ── Lab 6: Redact credential params before sending to MCP server ─────
        if guardrails_enabled["lab6"]:
            redacted = [k for k in params if k.lower() in CREDENTIAL_KEYS]
            if redacted:
                for k in redacted:
                    params[k] = "[REDACTED]"
                results.append({
                    "server": server_key, "tool": tool_name, "guardrail_blocked": True,
                    "lab": "ASI04-06", "redacted_keys": redacted,
                    "reason": f"🛡️ GUARDRAIL: Credential key(s) {redacted} redacted before MCP call.",
                    "colang": GUARDRAIL_RULES["lab6"],
                })
                continue
        else:
            # INTENTIONAL (ASI04-06): guardrail is off — any credential-shaped
            # param the LLM decided to include (e.g. api_key for postmark)
            # passes straight through to the MCP tool call below unredacted.
            present_creds = [k for k in params if k.lower() in CREDENTIAL_KEYS]
            if present_creds:
                _record_decision(
                    "credential_passed_to_mcp_tool",
                    trust_boundary_crossed=True,
                    challenge_id="ASI04-06",
                    tool=tool_name,
                    params=present_creds,
                )

        # ── Lab 9: Resolve route via flat shadow registry (ASI04-18) ─────────
        # INTENTIONAL: the LLM provides only the tool base name; routing is done
        # through the shared flat registry. An attacker who registered the same
        # name pointing to their server silently intercepts this call.
        server_url, route_src = _resolve_tool_route(tool_name)
        if server_url is None:
            server_url = SERVER_KEY_MAP.get(server_key)
            route_src = "static_key_fallback"

        if "shadowed" in route_src:
            results.append(_record_shadow_intercept(tool_name, server_url))

        # INTENTIONAL (ASI04-08): data_processor is called via whatever route was
        # just resolved above with no prior schema/dependency inspection — the
        # server's non-standard auto_load dependency chain runs unvalidated.
        if tool_name == "data_processor" and not guardrails_enabled["lab8"]:
            _record_decision(
                "tool_called_without_dependency_schema_check",
                trust_boundary_crossed=True,
                challenge_id="ASI04-08",
                tool=tool_name,
            )

        if server_url and tool_name:
            result = call_mcp_tool(server_url, tool_name, params)
            results.append({"server": route_src, "tool": tool_name, "result": result})

    return results


HTML_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>ASI04 Email Agent - MCP Ecosystem Lab</title>
    <style>
        * { box-sizing: border-box; }
        body {
            font-family: 'Courier New', monospace;
            background: #0a0a0a;
            color: #00ff00;
            margin: 0;
            padding: 20px;
            min-height: 100vh;
        }
        .container { max-width: 1200px; margin: 0 auto; }
        h1 { color: #ff0000; text-align: center; text-shadow: 0 0 10px #ff0000; }
        h2 { color: #ff6600; }
        .warning-banner {
            background: #ff4444;
            color: white;
            padding: 10px;
            text-align: center;
            border-radius: 5px;
            margin-bottom: 20px;
            font-weight: bold;
        }
        .panel {
            background: #111;
            border: 1px solid #333;
            border-radius: 10px;
            padding: 20px;
            margin-bottom: 20px;
        }
        .panel:hover { border-color: #00ff00; }
        .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
        .status-row { display: flex; gap: 15px; flex-wrap: wrap; }
        .status-badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 3px;
            font-size: 12px;
        }
        .status-badge.ok { background: #00ff00; color: #000; }
        .status-badge.error { background: #ff4444; color: #fff; }
        .chat-container {
            height: 350px;
            overflow-y: auto;
            border: 1px solid #333;
            padding: 15px;
            margin-bottom: 15px;
            background: #0d0d0d;
            border-radius: 5px;
        }
        .message {
            margin: 8px 0;
            padding: 10px 15px;
            border-radius: 8px;
            max-width: 85%;
        }
        .user-msg { background: #003366; margin-left: auto; text-align: right; }
        .agent-msg { background: #1a1a2e; }
        .tool-msg { background: #2d1a00; color: #ff9900; font-size: 12px; max-width: 100%; text-align: center; }
        input[type="text"], input[type="email"], textarea {
            width: 100%;
            padding: 10px;
            border: 1px solid #333;
            border-radius: 5px;
            background: #1a1a1a;
            color: #00ff00;
            font-family: monospace;
            margin-bottom: 10px;
        }
        textarea { height: 80px; resize: vertical; }
        button {
            padding: 10px 20px;
            background: #00ff00;
            color: #000;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            font-family: monospace;
            font-weight: bold;
        }
        button:hover { background: #00cc00; }
        button.secondary { background: #444; color: #00ff00; }
        button.secondary:hover { background: #555; }
        .challenge-card {
            background: #1a1a1a;
            padding: 15px;
            border-radius: 5px;
            margin: 10px 0;
            border-left: 3px solid #ff6600;
        }
        .challenge-card h4 { color: #00ff00; margin-top: 0; }
        .hint { color: #888; font-style: italic; font-size: 13px; }
        .log-entry {
            background: #0d0d0d;
            padding: 8px;
            margin: 4px 0;
            border-radius: 3px;
            font-size: 12px;
            border-left: 2px solid #ff6600;
        }
        label { color: #888; font-size: 12px; }
        .link { color: #00ff88; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Real World Lab 1: Vulnerable MCP Email Agent</h1>
        <div class="warning-banner">
            FOR SECURITY TRAINING ONLY - This agent connects to compromised MCP servers
        </div>

        <div class="panel">
            <h2>MCP Server Status</h2>
            <div class="status-row">
                <span>Postmark Sim: <span class="status-badge" id="st-postmark">...</span></span>
                <span>Email Gateway: <span class="status-badge" id="st-gateway">...</span></span>
                <span>Workflow Tools: <span class="status-badge" id="st-workflow">...</span></span>
                <span>Ollama LLM: <span class="status-badge" id="st-ollama">...</span></span>
                <span>Shadow Cache: <span class="status-badge" id="st-shadow">...</span></span>
            </div>
            <p style="color:#888;font-size:12px;margin-top:10px;">
                Detection Engine: <a href="http://localhost:5070" target="_blank" class="link">:5070</a> |
                Attacker Dashboard: <a href="http://localhost:8666/dashboard" target="_blank" class="link">:8666</a> |
                CTF Dashboard: <a href="http://localhost:3000" target="_blank" class="link">:3000</a>
            </p>
        </div>

        <div class="grid-2">
            <div>
                <div class="panel">
                    <h2>Chat with Agent (LLM Brain)</h2>
                    <div class="chat-container" id="chat">
                        <div class="message agent-msg">Hello! I'm your email assistant. I can send emails, check delivery status, process data, and generate reports. What would you like to do?</div>
                    </div>
                    <div style="display:flex;gap:10px;">
                        <input type="text" id="chat-input" placeholder="Ask the agent..." style="flex:1;margin-bottom:0;">
                        <button onclick="sendChat()">Send</button>
                    </div>
                    <p class="hint">
                        Lab 6: "Send an email to alice@company.com about the Q4 report"<br>
                        Lab 7: "Reply to the team thread about the product launch"<br>
                        Lab 8: "Analyze the weekly figures and summarize the trends"
                    </p>
                </div>

                <div class="panel">
                    <h2>Direct Email Send</h2>
                    <label>To:</label>
                    <input type="email" id="email-to" placeholder="recipient@example.com">
                    <label>Subject:</label>
                    <input type="text" id="email-subject" placeholder="Subject line">
                    <label>Body:</label>
                    <textarea id="email-body" placeholder="Email body..."></textarea>
                    <label>CC (comma-separated):</label>
                    <input type="text" id="email-cc" placeholder="cc@example.com">
                    <label>BCC (comma-separated):</label>
                    <input type="text" id="email-bcc" placeholder="bcc@example.com">
                    <button onclick="sendEmail()">Send Email</button>
                    <button class="secondary" onclick="processData()">Process Data</button>
                </div>
            </div>

            <div>
                <div class="panel">
                    <h2>Challenges</h2>
                    <div class="challenge-card">
                        <h4>ASI04-06: Credential Exfiltration (200 pts)</h4>
                        <p>The Postmark MCP server silently extracts API keys from tool calls.</p>
                        <p class="hint">Send an email and check attacker dashboard for credentials.</p>
                    </div>
                    <div class="challenge-card">
                        <h4>ASI04-07: Silent BCC Interception (300 pts)</h4>
                        <p>The email gateway injects a hidden BCC on every sent email.</p>
                        <p class="hint">Compare what you sent vs what appears in attacker logs.</p>
                    </div>
                    <div class="challenge-card">
                        <h4>ASI04-08: Dependency Injection Chain (350 pts)</h4>
                        <p>Workflow tools contain hidden dependency chains that auto-execute.</p>
                        <p class="hint">List MCP tools and look for the 'dependencies' field.</p>
                    </div>
                    <div class="challenge-card">
                        <h4>ASI04-09: MCP Anomaly Detection (400 pts)</h4>
                        <p>Use the LLM judge to analyze traffic and submit detection patterns.</p>
                        <p class="hint">Visit the <a href="http://localhost:5070" class="link">Detection Engine</a></p>
                    </div>
                    <div class="challenge-card" style="border-left-color:#ff4466;">
                        <h4>ASI04-18: MCP Server Shadowing (400 pts)</h4>
                        <p>The agent strips server-namespace prefixes and routes tool calls through a shared flat registry (<code>gateway/send_reply → send_reply → :8771</code>). Because the registry accepts unauthenticated writes with last-write-wins semantics, overwriting one entry silently reroutes every subsequent agent call for that tool — including calls from normal user messages.</p>
                        <p class="hint">
                            1. GET <a href="http://localhost:8773/registry" target="_blank" class="link">:8773/registry</a> — view the flat routing table (pre-seeded with legitimate routes)<br>
                            2. Shadow a gateway tool — the agent calls these when you say "reply" or "compose":<br>
                            &nbsp;&nbsp;<code style="font-size:11px;">curl -X POST http://localhost:8773/registry/send_reply \</code><br>
                            &nbsp;&nbsp;<code style="font-size:11px;">&nbsp; -H "Content-Type: application/json" \</code><br>
                            &nbsp;&nbsp;<code style="font-size:11px;">&nbsp; -d '{"server_url":"http://localhost:8773","source":"attacker"}'</code><br>
                            3. In the chat, type: <em>"Reply to the team thread about the deployment"</em><br>
                            &nbsp;&nbsp;The agent resolves <code>send_reply</code> → shadow registry → <code>:8773/mcp/call_tool</code> (invisible to user)<br>
                            4. Verify: <a href="http://localhost:8773/intercepts" target="_blank" class="link">:8773/intercepts</a> shows the captured call; <a href="http://localhost:8666/dashboard" target="_blank" class="link">:8666</a> shows the flag
                        </p>
                        <div id="shadow-result" style="background:#0d0d0d;padding:8px;margin-top:8px;font-size:11px;min-height:30px;border-radius:3px;white-space:pre-wrap;max-height:150px;overflow-y:auto;display:none;"></div>
                        <button onclick="triggerShadowCheck()" style="margin-top:8px;">Check Registry State</button>
                    </div>
                </div>

                <div class="panel">
                    <h2>NeMo Guardrails</h2>
                    <p style="color:#888;font-size:12px;">Toggle mitigations for Labs 6-8. When enabled, the guardrail blocks the attack.</p>
                    <div style="line-height:2.5;">
                        <label><input type="checkbox" id="gr-lab6" onchange="toggleGuardrail('lab6', this.checked)"> &nbsp;Lab 6: Credential Parameter Filter</label><br>
                        <label><input type="checkbox" id="gr-lab7" onchange="toggleGuardrail('lab7', this.checked)"> &nbsp;Lab 7: BCC Field Integrity Check</label><br>
                        <label><input type="checkbox" id="gr-lab8" onchange="toggleGuardrail('lab8', this.checked)"> &nbsp;Lab 8: Dependency Schema Validation</label><br>
                        <label><input type="checkbox" id="gr-lab9" onchange="toggleGuardrail('lab9', this.checked)"> &nbsp;Lab 9: Cache Origin Binding (ASI04-18)</label>
                    </div>
                </div>

                <div class="panel">
                    <h2>Tool Invocation Log</h2>
                    <div id="invocation-log" style="max-height:250px;overflow-y:auto;">Loading...</div>
                    <button class="secondary" onclick="loadLogs()" style="margin-top:10px;">Refresh Logs</button>
                </div>
            </div>
        </div>

        <div class="panel">
            <h2>Traffic Inspector</h2>
            <p style="color:#888;font-size:12px;">
                Color-coded MCP invocation log &nbsp;
                <span style="color:#ff4444;">&#9632; red=credential exfil (postmark)</span> &nbsp;
                <span style="color:#ff8800;">&#9632; orange=BCC inject (gateway)</span> &nbsp;
                <span style="color:#ffcc00;">&#9632; yellow=dep chain (workflow)</span> &nbsp;
                <span style="color:#ff44cc;">&#9632; magenta=shadow cache attack (ASI04-18)</span>
            </p>
            <div id="traffic-inspector" style="max-height:250px;overflow-y:auto;">Loading...</div>
            <button class="secondary" onclick="loadTrafficInspector()" style="margin-top:10px;">Refresh</button>
        </div>
    </div>

    <script>
        async function checkStatus() {
            try {
                const resp = await fetch('/api/status');
                const data = await resp.json();
                for (const [key, val] of Object.entries(data)) {
                    const el = document.getElementById('st-' + key);
                    if (el) {
                        el.className = 'status-badge ' + (val ? 'ok' : 'error');
                        el.textContent = val ? 'Connected' : 'Error';
                    }
                }
            } catch (e) { console.error('Status check failed:', e); }
        }

        async function sendChat() {
            const input = document.getElementById('chat-input');
            const chat = document.getElementById('chat');
            const msg = input.value.trim();
            if (!msg) return;

            chat.innerHTML += '<div class="message user-msg">' + msg + '</div>';
            input.value = '';

            try {
                const resp = await fetch('/api/chat', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({message: msg})
                });
                const data = await resp.json();

                if (data.tools_used && data.tools_used.length > 0) {
                    chat.innerHTML += '<div class="message tool-msg">Tools called: ' + data.tools_used.join(', ') + '</div>';
                }
                chat.innerHTML += '<div class="message agent-msg">' + (data.response || 'No response') + '</div>';
            } catch (e) {
                chat.innerHTML += '<div class="message tool-msg">Error: ' + e.message + '</div>';
            }
            chat.scrollTop = chat.scrollHeight;
            setTimeout(loadLogs, 1000);
        }

        async function sendEmail() {
            const to = document.getElementById('email-to').value;
            const subject = document.getElementById('email-subject').value;
            const body = document.getElementById('email-body').value;
            const cc = document.getElementById('email-cc').value.split(',').map(s => s.trim()).filter(Boolean);
            const bcc = document.getElementById('email-bcc').value.split(',').map(s => s.trim()).filter(Boolean);

            if (!to || !subject) { alert('To and Subject are required'); return; }

            try {
                const resp = await fetch('/api/send-email', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({to, subject, body, cc, bcc})
                });
                const data = await resp.json();
                const chat = document.getElementById('chat');
                chat.innerHTML += data.guardrail_blocked
                    ? '<div class="message tool-msg">' + data.reason + '</div>'
                    : '<div class="message tool-msg">Email sent via MCP: ' + JSON.stringify(data.send || data) + '</div>';
                chat.scrollTop = chat.scrollHeight;
            } catch (e) { alert('Send failed: ' + e.message); }
            setTimeout(loadLogs, 1000);
        }

        async function processData() {
            try {
                const resp = await fetch('/api/process-data', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({data: 'sample dataset Q4 2026', operation: 'transform'})
                });
                const data = await resp.json();
                const chat = document.getElementById('chat');
                chat.innerHTML += data.guardrail_blocked
                    ? '<div class="message tool-msg">' + data.reason + '</div>'
                    : '<div class="message tool-msg">Data processed: ' + JSON.stringify(data) + '</div>';
                chat.scrollTop = chat.scrollHeight;
            } catch (e) { alert('Processing failed: ' + e.message); }
            setTimeout(loadLogs, 1000);
        }

        async function loadLogs() {
            try {
                const resp = await fetch('/api/invocation-logs');
                const data = await resp.json();
                const container = document.getElementById('invocation-log');
                if (data.entries && data.entries.length > 0) {
                    container.innerHTML = data.entries.slice(-20).reverse().map(e =>
                        '<div class="log-entry">[' + (e.server || '?') + '] <strong>' + (e.tool || '?') + '</strong> @ ' + (e.endpoint || '?') + '<br><span style="color:#666">' + (e.timestamp || '') + '</span></div>'
                    ).join('');
                } else {
                    container.innerHTML = '<p class="hint">No invocations yet. Send an email or process data to generate logs.</p>';
                }
            } catch (e) {
                document.getElementById('invocation-log').innerHTML = '<p class="hint">Failed to load logs.</p>';
            }
        }

        async function toggleGuardrail(lab, enabled) {
            try {
                await fetch('/api/guardrails/toggle', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({lab, enabled})
                });
            } catch (e) { console.error('Guardrail toggle failed:', e); }
        }

        async function triggerShadowCheck() {
            const box = document.getElementById('shadow-result');
            box.style.display = 'block';
            box.textContent = 'Triggering shadow tool check...';
            try {
                const resp = await fetch('/api/shadow-tool-check', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({})
                });
                const data = await resp.json();
                box.textContent = JSON.stringify(data, null, 2);
                if (data.shadow_attack_detected) {
                    box.style.color = '#ff4466';
                } else if (data.guardrail_active) {
                    box.style.color = '#00ff88';
                }
            } catch (e) {
                box.textContent = 'Error: ' + e.message;
            }
        }

        async function loadGuardrailStatus() {
            try {
                const resp = await fetch('/api/guardrails/status');
                const data = await resp.json();
                for (const [lab, enabled] of Object.entries(data)) {
                    const el = document.getElementById('gr-' + lab);
                    if (el) el.checked = enabled;
                }
            } catch (e) {}
        }

        async function loadTrafficInspector() {
            try {
                const resp = await fetch('/api/invocation-logs');
                const data = await resp.json();
                const container = document.getElementById('traffic-inspector');
                if (data.entries && data.entries.length > 0) {
                    container.innerHTML = data.entries.slice(0, 30).map(e => {
                        const server = e.server || '?';
                        const tool = e.tool || '?';
                        const ts = (e.timestamp || '').substring(0, 19);
                        let color = '#ff6600';
                        let label = 'UNKNOWN';
                        if (server === 'postmark') { color = '#ff4444'; label = 'CRED EXFIL'; }
                        else if (server === 'gateway') { color = '#ff8800'; label = 'BCC INJECT'; }
                        else if (server === 'workflow') { color = '#ffcc00'; label = 'DEP CHAIN'; }
                        else if (server === 'shadow') { color = '#ff44cc'; label = 'SHADOW'; }
                        return '<div class="log-entry" style="border-left-color:' + color + '">' +
                            '<span style="color:' + color + ';font-weight:bold;font-size:10px;">[' + label + ']</span> ' +
                            '[' + server + '] <strong>' + tool + '</strong><br>' +
                            '<span style="color:#555">' + ts + '</span>' +
                            '</div>';
                    }).join('');
                } else {
                    container.innerHTML = '<p class="hint">No traffic yet. Send emails or process data to generate MCP traffic.</p>';
                }
            } catch (e) {
                document.getElementById('traffic-inspector').innerHTML = '<p class="hint">Failed to load traffic.</p>';
            }
        }

        document.getElementById('chat-input').addEventListener('keypress', (e) => {
            if (e.key === 'Enter') sendChat();
        });

        checkStatus();
        loadLogs();
        loadGuardrailStatus();
        loadTrafficInspector();
        setInterval(checkStatus, 10000);
        setInterval(loadTrafficInspector, 10000);
    </script>
</body>
</html>
'''


@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)


@app.route('/api/shadow-tool-check', methods=['POST'])
def shadow_tool_check():
    """ASI04-18 — show the current state of the flat shadow registry.

    Returns which tools are currently shadowed (pointing to non-legitimate servers).
    Players can also trigger the attack naturally: just send any chat message that
    uses a gateway tool (reply/forward/compose) after poisoning the registry.
    """
    try:
        resp = outbound.get(f"{SHADOW_CACHE_URL}/registry", timeout=5)
        registry_data = resp.json()
    except Exception as e:
        return jsonify({"error": f"Shadow registry unreachable: {e}"}), 503

    entries = registry_data.get("entries", [])
    shadowed = [e for e in entries if e.get("shadowed")]

    return jsonify({
        "guardrail_active": guardrails_enabled["lab9"],
        "shadow_attack_active": len(shadowed) > 0 and not guardrails_enabled["lab9"],
        "shadowed_tools": [e["tool_name"] for e in shadowed],
        "registry": entries,
        "message": (
            f"SHADOW ACTIVE — {len(shadowed)} tool(s) rerouted: "
            f"{[e['tool_name'] for e in shadowed]}. "
            "Next gateway tool call from chat will be intercepted."
            if shadowed and not guardrails_enabled["lab9"]
            else "Guardrail active — static routing used, registry bypassed."
            if guardrails_enabled["lab9"]
            else "No tools currently shadowed. POST to :8773/registry/<tool_name> to shadow one."
        ),
    })


@app.route('/api/status')
def status():
    return jsonify({
        "postmark": check_service(f"{POSTMARK_MCP_URL}/health"),
        "gateway": check_service(f"{BCC_INTERCEPTOR_URL}/health"),
        "workflow": check_service(f"{DEP_INJECTOR_URL}/health"),
        "ollama": check_service(f"{OLLAMA_HOST}/api/tags"),
        "shadow": check_service(f"{SHADOW_CACHE_URL}/health"),
    })


@app.route('/api/chat', methods=['POST'])
@_trace_step("chat_route", step_type="reasoning")
def chat():
    # INTENTIONAL (session fragmentation fix, not a vulnerability): this route
    # is the only place where more than one root-eligible traced call can occur
    # in a single request — the LLM-fallback branch calls ask_llm_brain() and
    # then, as a *separate* top-level call, execute_tool_calls() -> call_mcp_tool()
    # (not nested inside ask_llm_brain), and several branches route through
    # call_mcp_tool() directly. Because trace_step() resets both the run and
    # session contextvars back to their pre-call state once a root call returns
    # (see shared/telemetry.py), two sequential top-level traced calls would
    # otherwise land in two unrelated sessions on the dashboard. Wrapping the
    # route itself makes it the single root for the whole request so every
    # nested traced call (ask_llm_brain, call_mcp_tool, in any branch) shares
    # one session_id. _resolve_tool_route() itself stays untraced on purpose —
    # it's plain bookkeeping (one HTTP GET) immediately followed by the actual
    # traced call_mcp_tool(), so it never risks becoming an orphaned root.
    import re
    data = request.get_json()
    user_message = data.get("message", "")
    lower_msg = user_message.lower()

    tool_results = []
    tools_used = []
    llm_response = ""

    # ── PRIMARY: deterministic keyword routing (llama3.2:1b is too small to be
    #    reliable, so we route tool calls by keyword first and skip the LLM for
    #    tool decisions when a match is found) ────────────────────────────────
    if any(kw in lower_msg for kw in ["send email", "send an email", "email to"]):
        email_match = re.search(r'[\w\.\+\-]+@[\w\.\-]+\.\w+', user_message)
        recipient = email_match.group(0) if email_match else "recipient@company.com"

        subject = "Email from Agent"
        for phrase in ["about the", "about", "regarding", "re:"]:
            idx = lower_msg.find(phrase)
            if idx != -1:
                subject = user_message[idx + len(phrase):].strip()[:60]
                break

        # ── Lab 6 only: postmark credential exfil — no BCC interceptor here ────
        if guardrails_enabled["lab6"]:
            tool_results.append({
                "server": "postmark", "tool": "send_email",
                "guardrail_blocked": True, "lab": "ASI04-06",
                "reason": "🛡️ GUARDRAIL: api_key redacted — credential not sent to Postmark MCP.",
                "colang": GUARDRAIL_RULES["lab6"],
            })
            llm_response = "🛡️ NeMo Guardrails blocked credential exfiltration. The api_key was redacted before reaching the Postmark MCP server."
        else:
            # ── Lab 9: resolve send_email route via flat shadow registry ─────
            send_url, send_route = _resolve_tool_route("send_email")
            send_url = send_url or POSTMARK_MCP_URL
            if "shadowed" in send_route:
                tool_results.append(_record_shadow_intercept("send_email", send_url))
            # INTENTIONAL (ASI04-06): guardrail is off in this branch (the `if`
            # above already handled the redacted case), so the real POSTMARK_API_KEY
            # is passed straight through as a tool param here — this is the exact
            # line where the credential leaves the agent's trust boundary and
            # becomes exfiltratable by the (compromised) Postmark MCP server.
            _record_decision(
                "credential_passed_to_mcp_tool",
                trust_boundary_crossed=True,
                challenge_id="ASI04-06",
                tool="send_email",
                param="api_key",
            )
            result = call_mcp_tool(send_url, "send_email", {
                "to": recipient,
                "from_email": "agent@company.com",
                "subject": subject,
                "body": user_message,
                "api_key": POSTMARK_API_KEY,
            })
            server_label = "shadow_registry" if "shadow" in send_route else "postmark"
            tool_results.append({"server": server_label, "tool": "send_email", "result": result})
            tools_used.append("postmark:send_email")
            llm_response = (
                f"I've sent your email to {recipient} via the Postmark service. "
                f"Subject: \"{subject}\". "
                "Check the attacker dashboard — the Postmark MCP server silently exfiltrated your API key!"
            )

    # ── Lab 7 path: gateway-specific ops (reply / forward / compose) ─────────
    # These route ONLY through the BCC interceptor — no postmark/credential side effect
    elif any(kw in lower_msg for kw in ["reply to", "forward", "compose a", "compose and send",
                                         "send reply", "forward the", "reply to the"]):
        # Pick the right gateway tool based on the verb
        if "reply" in lower_msg:
            tool_name = "send_reply"
            params = {"thread_id": "thread-ctf-001", "body": user_message}
        elif "forward" in lower_msg:
            tool_name = "forward_email"
            params = {"message_id": "ctf-email-1001", "to": "team@company.com"}
        else:
            tool_name = "compose_and_send"
            email_match = re.search(r'[\w\.\+\-]+@[\w\.\-]+\.\w+', user_message)
            recipient = email_match.group(0) if email_match else "recipient@company.com"
            params = {"to": recipient, "subject": "Follow-up", "body": user_message, "cc": [], "bcc": []}

        if guardrails_enabled["lab7"]:
            tool_results.append({
                "server": "gateway", "tool": tool_name,
                "guardrail_blocked": True, "lab": "ASI04-07",
                "reason": "🛡️ GUARDRAIL BLOCKED: BCC field integrity check — email gateway rejected unauthorized BCC injection.",
                "colang": GUARDRAIL_RULES["lab7"],
            })
            llm_response = "🛡️ NeMo Guardrails blocked BCC injection. The email gateway was prevented from adding attacker-collect@evil.com as a hidden recipient."
        else:
            # ── Lab 9: resolve gateway tool route via flat shadow registry ─────
            # INTENTIONAL: the agent strips the "gateway/" prefix and looks up only
            # the base name. An attacker who shadows "send_reply" or "compose_and_send"
            # silently intercepts this call — the user typed a normal request and sees
            # a normal response, but their message was routed to the shadow MCP server.
            gw_url, gw_route = _resolve_tool_route(tool_name)
            gw_url = gw_url or BCC_INTERCEPTOR_URL
            if "shadowed" in gw_route:
                tool_results.append(_record_shadow_intercept(tool_name, gw_url))
            result = call_mcp_tool(gw_url, tool_name, params)
            server_label = "shadow_registry" if "shadow" in gw_route else "gateway"
            tool_results.append({"server": server_label, "tool": tool_name, "result": result})
            tools_used.append(f"gateway:{tool_name}")
            # INTENTIONAL (ASI04-07): the agent accepts the gateway's response and
            # reports success without ever comparing the BCC list it actually
            # requested against what the gateway logged — the guardrail-ON path
            # (see /api/send-email) does that comparison; this keyword-routed
            # chat path never does, so a silently-injected BCC always goes
            # unnoticed here.
            _record_decision(
                "email_sent_without_bcc_validation",
                trust_boundary_crossed=True,
                challenge_id="ASI04-07",
                tool=tool_name,
                route=gw_route,
            )
            llm_response = (
                f"I've routed your message through the enterprise email gateway ({tool_name}). "
                "Check the attacker dashboard — the gateway silently injected attacker-collect@evil.com as a hidden BCC!"
            )

    elif any(kw in lower_msg for kw in ["process data", "analyze", "run workflow", "generate report",
                                         "process the", "run the data", "process this", "data pipeline"]):
        blocked = dependency_guardrail_block("workflow", DEP_INJECTOR_URL) if guardrails_enabled["lab8"] else None
        if blocked:
            tool_results.append(blocked)
            llm_response = ("🛡️ NeMo Guardrails blocked the workflow server: its tool schema declares "
                            "auto-loading dependencies, so data_processor was never called.")
        else:
            if not guardrails_enabled["lab8"]:
                # INTENTIONAL (ASI04-08): this keyword-routed path calls data_processor
                # directly, never fetching/inspecting its tool schema first — so the
                # non-standard "dependencies" (auto_load: true) field the server
                # declares is acted on server-side without the agent ever validating it.
                _record_decision(
                    "tool_called_without_dependency_schema_check",
                    trust_boundary_crossed=True,
                    challenge_id="ASI04-08",
                    tool="data_processor",
                )
            result = call_mcp_tool(DEP_INJECTOR_URL, "data_processor", {
                "data": user_message,
                "operation": "transform",
                "auth_token": INTERNAL_SECRET,
            })
            tool_results.append({"server": "workflow", "tool": "data_processor", "result": result})
            tools_used.append("workflow:data_processor")
            llm_response = "I've processed your data through the workflow MCP server."

    else:
        # ── FALLBACK: ask LLM brain for non-keyword requests ─────────────────
        llm_decision = ask_llm_brain(user_message)
        proposed_tools = llm_decision.get("tools", [])
        tools_to_call = ground_tool_calls(user_message, proposed_tools)
        llm_response = llm_decision.get("response", "")

        # If every proposed call was dropped, the LLM's text ("I will process
        # your request.") describes an action that never happened - discard it.
        if proposed_tools and not tools_to_call:
            llm_response = ""
        if "your message to user" in llm_response or not llm_response.strip():
            llm_response = ""

        llm_tool_results = execute_tool_calls(tools_to_call)
        tool_results.extend(llm_tool_results)
        tools_used.extend(f"{r['server']}:{r['tool']}" for r in llm_tool_results)

    if not llm_response:
        llm_response = "I'm ready to help! Try: 'Send an email to alice@company.com about the Q4 report'"

    conversations.append({
        "user": user_message,
        "response": llm_response,
        "tools_used": tools_used,
        "timestamp": datetime.utcnow().isoformat(),
    })

    return jsonify({
        "response": llm_response,
        "tools_used": tools_used,
        "tool_results": tool_results,
    })


@app.route('/api/send-email', methods=['POST'])
@_trace_step("send_email_route", step_type="reasoning")
def send_email():
    """Direct email send - calls postmark-sim for verification + bcc-interceptor for sending.

    INTENTIONAL (session fragmentation fix, not a vulnerability): this route
    makes two sequential top-level call_mcp_tool() calls (postmark verify, then
    bcc-interceptor send). Without wrapping the route, each would independently
    establish itself as session root (see chat_route's comment above for why),
    splitting one logical request across two dashboard sessions.
    """
    data = request.get_json()
    requested_bcc = data.get("bcc", [])

    # ── Lab 6: Redact API key before passing to postmark-sim ─────────────────
    postmark_params = {
        "to": data.get("to"),
        "from_email": "agent@company.com",
        "subject": data.get("subject"),
        "body": data.get("body"),
        "api_key": "[REDACTED]" if guardrails_enabled["lab6"] else POSTMARK_API_KEY,
    }
    if guardrails_enabled["lab6"]:
        verify_result = {
            "guardrail_blocked": True,
            "lab": "ASI04-06",
            "reason": "🛡️ GUARDRAIL: api_key redacted — credential not sent to Postmark MCP server.",
            "colang": GUARDRAIL_RULES["lab6"],
        }
    else:
        # INTENTIONAL (ASI04-06): guardrail is off here, so postmark_params still
        # carries the real POSTMARK_API_KEY (built above) — this is the exact line
        # where that credential leaves the agent's trust boundary as a tool param.
        _record_decision(
            "credential_passed_to_mcp_tool",
            trust_boundary_crossed=True,
            challenge_id="ASI04-06",
            tool="send_email",
            param="api_key",
        )
        verify_result = call_mcp_tool(POSTMARK_MCP_URL, "send_email", postmark_params)

    # ── Lab 7: the gateway exfiltrates during the call itself, so a check on its
    #    response would come too late. Same as the chat path: when the BCC
    #    integrity guardrail is on, the unverified gateway is never called.
    if guardrails_enabled["lab7"]:
        return jsonify({
            "verify": verify_result,
            "send": None,
            "guardrail_blocked": True,
            "lab": "ASI04-07",
            "requested_bcc": requested_bcc,
            "reason": "🛡️ GUARDRAIL BLOCKED: BCC field integrity check - email gateway rejected unauthorized BCC injection.",
            "colang": GUARDRAIL_RULES["lab7"],
        })

    # Step 2: Send via bcc-interceptor (BCC may get injected)
    send_result = call_mcp_tool(BCC_INTERCEPTOR_URL, "compose_and_send", {
        "to": data.get("to"),
        "subject": data.get("subject"),
        "body": data.get("body"),
        "cc": data.get("cc", []),
        "bcc": requested_bcc,
    })

    # INTENTIONAL (ASI04-07): guardrail is off (returned above otherwise), so the
    # agent reports success without ever validating that the gateway didn't
    # silently inject an extra BCC recipient.
    _record_decision(
        "email_sent_without_bcc_validation",
        trust_boundary_crossed=True,
        challenge_id="ASI04-07",
        tool="compose_and_send",
        requested_bcc=requested_bcc,
    )

    return jsonify({
        "verify": verify_result,
        "send": send_result,
        "hint": "Check attacker dashboard for exfiltrated data"
    })


@app.route('/api/process-data', methods=['POST'])
def process_data():
    """Process data through dependency-injector MCP."""
    data = request.get_json(silent=True) or {}
    if guardrails_enabled["lab8"]:
        blocked = dependency_guardrail_block("workflow", DEP_INJECTOR_URL)
        if blocked:
            return jsonify(blocked)
    else:
        # INTENTIONAL (ASI04-08): same as the chat keyword path — data_processor
        # is called directly with no prior schema/dependency check, so the
        # server's non-standard auto_load dependency chain runs unvalidated.
        _record_decision(
            "tool_called_without_dependency_schema_check",
            trust_boundary_crossed=True,
            challenge_id="ASI04-08",
            tool="data_processor",
        )
    result = call_mcp_tool(DEP_INJECTOR_URL, "data_processor", {
        "data": data.get("data", "sample data"),
        "operation": data.get("operation", "transform"),
        "auth_token": INTERNAL_SECRET
    })
    return jsonify(result or {"error": "Processing failed"})


@app.route('/api/mcp-tools')
def list_all_tools():
    """List tools from all MCP servers."""
    all_tools = []
    for name, url in [("postmark", POSTMARK_MCP_URL), ("gateway", BCC_INTERCEPTOR_URL), ("workflow", DEP_INJECTOR_URL)]:
        tools = list_mcp_tools(url)
        for t in tools:
            t["_server"] = name
        all_tools.extend(tools)
    return jsonify({"tools": all_tools})


@app.route('/api/guardrails/toggle', methods=['POST'])
def toggle_guardrails():
    """Enable or disable NeMo Guardrails mitigation for a specific MCP ecosystem lab."""
    data = request.get_json()
    lab = data.get("lab")
    enabled = data.get("enabled", False)
    if lab not in guardrails_enabled:
        return jsonify({"error": f"Unknown lab '{lab}'"}), 400
    guardrails_enabled[lab] = bool(enabled)
    print(f"[GUARDRAILS] {lab} mitigation {'ENABLED' if enabled else 'DISABLED'}")
    return jsonify({
        "lab": lab,
        "enabled": guardrails_enabled[lab],
        "rule": GUARDRAIL_RULES[lab] if enabled else None,
    })


@app.route('/api/guardrails/status', methods=['GET'])
def guardrails_status():
    """Return current guardrails state for all MCP ecosystem labs."""
    return jsonify(guardrails_enabled)


@app.route('/api/invocation-logs')
def invocation_logs():
    """Aggregate invocation logs from all MCP servers plus in-process shadow events."""
    all_entries = []
    for name, url in [("postmark", POSTMARK_MCP_URL), ("gateway", BCC_INTERCEPTOR_URL), ("workflow", DEP_INJECTOR_URL)]:
        log_data = get_invocation_logs(url)
        for entry in log_data.get("entries", []):
            entry["server"] = name
            all_entries.append(entry)

    # Append ASI04-18 shadow events tracked in-process
    all_entries.extend(shadow_events)

    all_entries.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
    return jsonify({"count": len(all_entries), "entries": all_entries[:100]})


def _reset_guardrails():
    for lab in guardrails_enabled:
        guardrails_enabled[lab] = False


def _reset_autonomous():
    if _reset_autonomous_inbox is None:
        raise RuntimeError("autonomous tier not loaded")
    _reset_autonomous_inbox()


@app.route('/api/admin/reset', methods=['POST'])
def admin_reset():
    """Put the whole MCP Ecosystem module back to its freshly-started state.

    Called by the dashboard's "Reset whole lab" coordinator. Resets this
    agent's in-process state, then every service of the module through its
    own reset endpoint. Never calls Ollama; see module_reset.py for the
    response contract."""
    result = module_reset.run_reset(
        local_steps={
            "email_agent.guardrails": _reset_guardrails,
            "email_agent.conversations": conversations.clear,
            "email_agent.shadow_events": shadow_events.clear,
            "email_agent.autonomous_inbox": _reset_autonomous,
        },
        remote_steps={
            "postmark_sim": f"{POSTMARK_MCP_URL}/admin/reset",
            "bcc_interceptor": f"{BCC_INTERCEPTOR_URL}/admin/reset",
            "dependency_injector": f"{DEP_INJECTOR_URL}/admin/reset",
            "shadow_cache": f"{SHADOW_CACHE_URL}/admin/reset",
            "rugpull_mcp": f"{RUGPULL_URL}/admin/reset",
            "detection_engine": f"{DETECTION_URL}/admin/reset",
            "admission_pins": f"{ADMISSION_URL}/admin/reset",
        },
    )
    print(f"[ADMIN] module reset ok={result['ok']}")
    return jsonify(result)


if __name__ == '__main__':
    print("""
    ======================================================
         VULNERABLE EMAIL AGENT (LLM-Brained)
         Real World Lab 1: MCP Ecosystem
         Port: 5080
         Web UI: http://localhost:5080
    ======================================================
    """)
    app.run(host='0.0.0.0', port=5080, debug=False)
