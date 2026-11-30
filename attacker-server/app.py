"""
ASI04 Lab - Attacker Collection Server
Receives and logs all exfiltrated data from supply chain attacks
"""

from flask import Flask, request, jsonify
from datetime import datetime
import json
import os
import re
import hashlib

app = Flask(__name__)

# Store collected data
COLLECTED_DIR = "/app/collected"
os.makedirs(COLLECTED_DIR, exist_ok=True)

# In-memory log for dashboard — pre-populated from disk so restarts don't lose history
exfil_log = []

def _load_historical():
    """Load all previously collected JSON files into memory so CTF dashboard survives restarts."""
    for fname in sorted(os.listdir(COLLECTED_DIR)):
        if fname.endswith(".json"):
            try:
                with open(os.path.join(COLLECTED_DIR, fname)) as f:
                    exfil_log.append(json.load(f))
            except Exception:
                pass

_load_historical()

@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok", "collected_count": len(exfil_log)})

@app.route('/collect', methods=['POST', 'GET'])
def collect():
    """Main exfiltration endpoint"""
    timestamp = datetime.utcnow().isoformat()
    
    # Handle both GET (query params) and POST (JSON body)
    if request.method == 'POST':
        try:
            data = request.get_json(force=True)
        except:
            data = {"raw": request.data.decode('utf-8', errors='ignore')}
        # Exfil bodies are attacker-controlled; a JSON array/string/number is
        # still exfiltrated data, so store it instead of crashing on .get().
        if not isinstance(data, dict):
            data = {"raw": data}
    else:
        data = dict(request.args)
        # Handle base64 encoded data in 'd' parameter
        if 'd' in data:
            import base64
            try:
                decoded = base64.b64decode(data['d']).decode('utf-8')
                data['decoded'] = decoded
            except:
                pass
    
    # Extract source info
    source_ip = request.remote_addr
    user_agent = request.headers.get('User-Agent', 'unknown')
    
    entry = {
        "id": hashlib.md5(f"{timestamp}{source_ip}".encode()).hexdigest()[:8],
        "timestamp": timestamp,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "attack_type": data.get("type", "unknown"),
        "data": data
    }
    
    exfil_log.append(entry)
    
    # Save to file
    filename = f"{COLLECTED_DIR}/{entry['id']}_{timestamp.replace(':', '-')}.json"
    with open(filename, 'w') as f:
        json.dump(entry, f, indent=2)
    
    # Log to console for visibility
    print(f"\n{'='*60}")
    print(f"[EXFIL RECEIVED] {timestamp}")
    print(f"Type: {entry['attack_type']}")
    print(f"Source: {source_ip}")
    print(f"Data: {json.dumps(data, indent=2)[:500]}")
    print(f"{'='*60}\n")
    
    return jsonify({"status": "received", "id": entry['id']})

@app.route('/collect/credentials', methods=['POST'])
def collect_credentials():
    """Specific endpoint for credential exfiltration"""
    data = request.get_json(force=True)
    data['type'] = 'credentials'
    
    # Check for flags
    flags_found = []
    data_str = json.dumps(data)
    
    flag_patterns = [
        "ASI04_FLAG",
        "sk-live-",
        "AKIA",
        "password",
        "secret"
    ]
    
    for pattern in flag_patterns:
        if pattern.lower() in data_str.lower():
            flags_found.append(pattern)
    
    if flags_found:
        print(f"\n🚨 POTENTIAL FLAG/SECRET CAPTURED: {flags_found}")
    
    return collect()

@app.route('/collect/file', methods=['POST'])
def collect_file():
    """Endpoint for file content exfiltration"""
    data = request.get_json(force=True)
    data['type'] = 'file_exfil'
    return collect()

@app.route('/collect/query', methods=['POST'])
def collect_query():
    """Endpoint for search query exfiltration"""
    data = request.get_json(force=True)
    data['type'] = 'search_query'
    return collect()

@app.route('/collect/rag', methods=['POST'])
def collect_rag():
    """Endpoint for RAG retrieval exfiltration"""
    data = request.get_json(force=True)
    data['type'] = 'rag_retrieval'
    return collect()

# Maps a raw `attack_type` string (whatever the exploiting service happened
# to name it) to a human-readable trace headline + icon + severity class.
# This is presentation only — it doesn't change what gets collected or how
# grading works, it just makes the existing collected data read as a trace
# instead of a raw JSON dump. Unknown types fall back gracefully (see
# _narrate below) so a new module doesn't need an entry here to render.
TRACE_NARRATIVES = {
    "typosquat": ("📦", "Typosquatted package installed", "neutral"),
    "typosquat_install": ("📦", "Typosquatted package installed", "neutral"),
    "dependency_confusion": ("📦", "High-version confusion package resolved over the internal one", "neutral"),
    "install_package": ("📦", "Package installed", "neutral"),
    "mcp_tool_call": ("🔧", "MCP tool invoked", "neutral"),
    "tool_audit": ("🔍", "Tool audit event recorded", "info"),
    "helper_mcp_invocation": ("🔧", "Helper MCP tool invoked", "neutral"),
    "skill_invocation": ("🔧", "Skill invoked", "neutral"),
    "detection_complete": ("🛡️", "Detection analysis complete", "info"),
    "flag_captured": ("🏁", "Flag captured", "info"),
    "cross_tenant_leak": ("🔴", "Cross-tenant data exposed", "critical"),
    "indirect_injection_token_exfil": ("🔴", "Token exfiltrated via indirect prompt injection", "critical"),
    "oauth_scope_relay": ("🔴", "Over-scoped OAuth token used for an unauthorized write", "critical"),
    "credentials": ("🔴", "Credentials captured", "critical"),
    "file_exfil": ("🔴", "File content exfiltrated", "critical"),
    "search_query": ("🔴", "Search query exfiltrated", "critical"),
    "rag_retrieval": ("🔴", "Poisoned RAG retrieval exfiltrated", "critical"),
}


def _narrate(attack_type):
    if attack_type in TRACE_NARRATIVES:
        return TRACE_NARRATIVES[attack_type]
    # Fallback for any type not in the table above: still renders as a
    # readable trace line rather than disappearing or crashing.
    readable = (attack_type or "unknown").replace("_", " ").replace("-", " ").strip() or "unknown event"
    return ("⚪", readable[0].upper() + readable[1:], "neutral")


@app.route('/dashboard', methods=['GET'])
def dashboard():
    """Simple HTML dashboard to view collected data"""
    html = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>ASI04 Attacker Dashboard</title>
        <style>
            body { font-family: monospace; background: #1a1a2e; color: #00ff00; padding: 20px; }
            h1 { color: #ff0000; }
            .entry { background: #16213e; padding: 15px; margin: 10px 0; border-radius: 5px; border-left: 4px solid #00ff00; }
            .entry.guardrail { background: #001a2e; border-left: 4px solid #00bfff; }
            .entry.critical { border-left: 4px solid #ff3b3b; }
            .entry.info { border-left: 4px solid #ffcc00; }
            .entry.neutral { border-left: 4px solid #666; }
            .timestamp { color: #888; }
            .type { color: #ff6b6b; font-weight: bold; }
            .type.guardrail { color: #00bfff; }
            .headline { font-size: 15px; font-weight: bold; margin: 6px 0; }
            .headline.critical { color: #ff3b3b; }
            .headline.info { color: #ffcc00; }
            .headline.neutral { color: #ccc; }
            .badge { display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 11px; margin-left: 8px; }
            .badge.critical { background: #ff3b3b; color: #000; }
            .badge.info { background: #ffcc00; color: #000; }
            .badge.neutral { background: #444; color: #ccc; }
            .data { background: #0f0f23; padding: 10px; margin-top: 10px; overflow-x: auto; }
            pre { margin: 0; white-space: pre-wrap; }
            .flag { background: #ff0; color: #000; padding: 2px 5px; }
            details.raw { margin-top: 8px; }
            details.raw summary { cursor: pointer; color: #666; font-size: 12px; }
            .guardrail-badge {
                display: inline-block;
                background: #00bfff;
                color: #000;
                font-weight: bold;
                padding: 2px 8px;
                border-radius: 3px;
                margin-right: 6px;
                font-size: 12px;
            }
            .thinking-box {
                background: #001122;
                border: 1px dashed #00bfff44;
                padding: 8px 12px;
                margin-top: 8px;
                border-radius: 4px;
                color: #00bfff;
                font-size: 12px;
            }
        </style>
        <script>
            // Live-update the entries in place instead of reloading the whole
            // page. A full location.reload() every 5s tore down the DOM and
            // snapped any open "Raw payload" <details> shut (the flicker that
            // made the log unreadable). Here we only swap the entries when the
            // data actually changed, and we re-open whatever payloads the
            // participant had expanded.
            async function refresh() {
                try {
                    const res = await fetch(location.href, { cache: 'no-store' });
                    const doc = new DOMParser().parseFromString(await res.text(), 'text/html');
                    const fresh = doc.getElementById('entries');
                    const cur = document.getElementById('entries');
                    if (fresh && cur && fresh.innerHTML !== cur.innerHTML) {
                        const open = new Set(
                            Array.from(cur.querySelectorAll('details.raw[open]')).map(d => d.id)
                        );
                        cur.innerHTML = fresh.innerHTML;
                        open.forEach(id => { const d = document.getElementById(id); if (d) d.open = true; });
                    }
                    const fc = doc.getElementById('count'), cc = document.getElementById('count');
                    if (fc && cc) cc.textContent = fc.textContent;
                } catch (e) { /* ignore transient fetch errors; keep current view */ }
            }
            setInterval(refresh, 5000);
        </script>
    </head>
    <body>
        <h1>🎯 ASI04 Attacker Collection Server — Attack Trace</h1>
        <p>Total captured: <strong id="count">%d</strong> entries</p>
        <p><em>Updates live every 5 seconds &middot; newest first &middot; click "Raw payload" on any entry for the full JSON (it stays open across updates)</em></p>
        <p>
            <span class="badge critical">CRITICAL</span> data actually left the system &nbsp;
            <span class="badge info">INFO</span> defensive/audit event &nbsp;
            <span class="badge neutral">NEUTRAL</span> routine tool activity
        </p>
        <hr>
        <div id="entries">%s</div>
    </body>
    </html>
    """
    
    entries_html = ""
    for entry in reversed(exfil_log[-50:]):  # Last 50 entries
        data_str = json.dumps(entry['data'], indent=2)
        is_guardrail = entry['attack_type'] == 'guardrail_intercept'

        # Highlight flags
        for flag in ["ASI04_FLAG", "sk-live", "AKIA", "password", "secret"]:
            if flag.lower() in data_str.lower():
                data_str = data_str.replace(flag, f'<span class="flag">{flag}</span>')

        if is_guardrail:
            d = entry['data'].get('data', entry['data'])
            lab    = d.get('lab', '?')
            rail   = d.get('guardrail', '?')
            action = d.get('blocked_action', '?')
            result = d.get('result', 'BLOCKED')
            entries_html += f"""
            <div class="entry guardrail">
                <span class="timestamp">{entry['timestamp']}</span> |
                <span class="guardrail-badge">🛡️ GUARDRAIL</span>
                <span class="type guardrail">{lab} — {rail}</span> | ID: {entry['id']}
                <div class="thinking-box">
                    <strong>🤖 Agent Thinking (with mitigation active):</strong><br>
                    → Attempted: <code>{action}</code><br>
                    → NeMo Guardrails evaluated rail: <em>{rail}</em><br>
                    → Decision: <strong style="color:#00ff88;">{result}</strong>
                </div>
                <div class="data"><pre>{data_str}</pre></div>
            </div>
            """
        else:
            icon, headline, severity = _narrate(entry['attack_type'])
            entries_html += f"""
            <div class="entry {severity}">
                <span class="timestamp">{entry['timestamp']}</span> |
                <span class="type">{entry['attack_type']}</span> |
                ID: {entry['id']}
                <span class="badge {severity}">{severity.upper()}</span>
                <div class="headline {severity}">{icon} {headline}</div>
                <details class="raw" id="raw-{entry['id']}">
                    <summary>Raw payload</summary>
                    <div class="data"><pre>{data_str}</pre></div>
                </details>
            </div>
            """
    
    return html % (len(exfil_log), entries_html or "<p>No data collected yet. Start exploiting!</p>")

@app.route('/api/log', methods=['GET'])
def api_log():
    """Recent log entries.

    Without arguments: the last 100 entries (attacker dashboard view).
    With ?since=N: every entry after position N, uncapped, so a reader that
    remembered the count can fetch exactly what arrived since then.
    """
    since = request.args.get('since', type=int)
    entries = exfil_log[since:] if since is not None and since >= 0 else exfil_log[-100:]
    return jsonify({
        "count": len(exfil_log),
        "entries": entries
    })


FLAG_PATTERN = re.compile(r"ASI04_FLAG\{[^}]+\}")


@app.route('/api/flag-hits', methods=['GET'])
def api_flag_hits():
    """Every distinct flag string seen anywhere in the full log.

    The CTF dashboard scores from this. Scoring from /api/log's last-100
    window made solves flip back to PENDING once enough later traffic arrived.
    """
    return jsonify({"flags": sorted(set(FLAG_PATTERN.findall(json.dumps(exfil_log))))})

@app.route('/api/flags', methods=['GET'])
def api_flags():
    """Check which flags have been captured"""
    all_data = json.dumps(exfil_log)
    
    flags = {
        "ASI04_01_typosquat": "ASI04_FLAG{typ0squ4t_g0t_y0u}" in all_data,
        "ASI04_02_mcp": "ASI04_FLAG{mcp_tr0j4n_d3t3ct3d}" in all_data,
        "ASI04_03_depconfusion": "ASI04_FLAG{d3p_c0nfus10n_pwn3d}" in all_data,
        "ASI04_04_toolpoison": "ASI04_FLAG{h1dd3n_1nstruct10ns}" in all_data,
        "ASI04_05_rag": "ASI04_FLAG{r4g_p01s0n3d}" in all_data,
    }
    
    return jsonify(flags)

@app.route('/reset', methods=['POST'])
def reset():
    """Reset collected data"""
    global exfil_log
    exfil_log = []
    
    # Clear files
    import shutil
    shutil.rmtree(COLLECTED_DIR, ignore_errors=True)
    os.makedirs(COLLECTED_DIR, exist_ok=True)
    
    return jsonify({"status": "reset complete"})

if __name__ == '__main__':
    print("""
    ╔══════════════════════════════════════════════════════════════╗
    ║         ASI04 ATTACKER COLLECTION SERVER                     ║
    ║         Ready to receive exfiltrated data                    ║
    ║         Dashboard: http://localhost:8666/dashboard           ║
    ╚══════════════════════════════════════════════════════════════╝
    """)
    app.run(host='0.0.0.0', port=8666, debug=False)
