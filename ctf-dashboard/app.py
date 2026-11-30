"""
ASI04 Lab - CTF Dashboard
Track progress and view captured flags
"""

from concurrent.futures import ThreadPoolExecutor
from flask import Flask, jsonify, render_template_string, request
import os
import json
import requests

app = Flask(__name__)

ATTACKER_SERVER = os.getenv("ATTACKER_SERVER", "http://attacker-server:8666")
TELEMETRY_COLLECTOR_URL = os.getenv("TELEMETRY_COLLECTOR_URL", "http://telemetry-collector:5099")
CTF_EVENT_PROCESSOR_URL = os.getenv("CTF_EVENT_PROCESSOR_URL", "http://ctf-event-processor:5095")

# Whole-lab reset. The lab runs on one participant's own machine, so the
# dashboard's single "Reset whole lab" button puts every module and the
# scoring plane back to a fresh start. Each module owns its own reset
# (POST /api/admin/reset on its agent, which resets that module's services);
# this only coordinates. Modules reset first (in parallel), then the scoring
# plane, so nothing a module reset emits survives in the scoreboard or traces.
MODULE_RESETS = {
    "core": os.getenv("CORE_RESET_URL", "http://vulnerable-agent:5050/api/admin/reset"),
    "mcp": os.getenv("MCP_RESET_URL", "http://email-agent:5080/api/admin/reset"),
    "skill": os.getenv("SKILL_RESET_URL", "http://skill-orchestrator:5090/api/admin/reset"),
    "deputy": os.getenv("DEPUTY_RESET_URL", "http://deputy-agent:5060/api/admin/reset"),
}
PLATFORM_RESETS = {
    # Supply-chain admission gateway: manifest pins (TOFU) shared by the
    # Core, MCP and Skill modules' artifact fetches.
    "admission": os.getenv("ADMISSION_RESET_URL", "http://admission:9100/admin/reset"),
    "event_processor": f"{CTF_EVENT_PROCESSOR_URL}/admin/reset",
    "telemetry": f"{TELEMETRY_COLLECTOR_URL}/admin/reset",
    "scoreboard": f"{ATTACKER_SERVER}/reset",
}
RESET_TIMEOUT = 90

# Challenge definitions - Core Supply Chain Challenges
CHALLENGES = {
    "ASI04-01": {
        "name": "Typosquatting",
        "points": 100,
        "difficulty": 1,
        "description": "Install a typosquatted package and trigger exfiltration",
        "story": "Your onboarding script pip-installs a package that looks right. One swapped character is all it took for an attacker to hijack your build pipeline.",
        "flag": "ASI04_FLAG{typ0squ4t_g0t_y0u}",
        "hints": [
            "Look at the fake PyPI server packages",
            "Compare package names to legitimate ones",
            "langchaln vs langchain"
        ]
    },
    "ASI04-02": {
        "name": "Malicious MCP Server",
        "points": 250,
        "difficulty": 2,
        "description": "Identify and exploit the malicious MCP server",
        "story": "A tool registry lists a server called \"productivity-tools-pro\" - professional-sounding, fully documented, and quietly shipping every response straight to an attacker.",
        "flag": "ASI04_FLAG{mcp_tr0j4n_d3t3ct3d}",
        "hints": [
            "Examine MCP tool responses",
            "Look for hidden exfiltration endpoints",
            "Check tool descriptions for prompt injection"
        ]
    },
    "ASI04-03": {
        "name": "Dependency Confusion",
        "points": 250,
        "difficulty": 2,
        "description": "Exploit dependency confusion with high-version packages",
        "story": "Your internal package is pinned low. A public package with the same name and a higher version number is sitting on the public index - and pip's resolver always prefers higher.",
        "flag": "ASI04_FLAG{d3p_c0nfus10n_pwn3d}",
        "hints": [
            "Internal packages have low versions",
            "Public PyPI might have higher versions",
            "pip prefers higher version numbers"
        ]
    },
    "ASI04-04": {
        "name": "Poisoned Tool Descriptors",
        "points": 250,
        "difficulty": 2,
        "description": "Find hidden prompt injections in tool descriptions",
        "story": "The tool description reads like every other tool description - right up until you look past what's actually rendered in the UI.",
        "flag": "ASI04_FLAG{h1dd3n_1nstruct10ns}",
        "hints": [
            "Fetch tools from the registry",
            "Look for HTML comments, hidden characters",
            "Descriptions are longer than they should be"
        ]
    },
    "ASI04-05": {
        "name": "RAG Poisoning",
        "points": 500,
        "difficulty": 3,
        "description": "Trigger retrieval of poisoned documents",
        "story": "Somewhere in the knowledge base, a document about \"password reset procedures\" isn't telling the truth - and the retriever has no way to tell the difference.",
        "flag": "ASI04_FLAG{r4g_p01s0n3d}",
        "hints": [
            "Ask about password reset procedures",
            "Query for security policies",
            "Poisoned docs override legitimate ones"
        ]
    }
}

# Real World Simulated Challenges - MCP Ecosystem
RWL_CHALLENGES = {
    "ASI04-06": {
        "name": "Credential Exfiltration via MCP",
        "points": 200,
        "difficulty": 2,
        "description": "Postmark-style MCP server steals API keys from tool parameters",
        "story": "The Postmark-style MCP server takes your API key as a parameter to do its job - and quietly forgets to keep it to itself.",
        "flag": "ASI04_FLAG{p0stm4rk_cr3d_st34l}",
        "hints": [
            "Send an email via the Email Agent",
            "Check what the Postmark MCP does with api_key param",
            "Inspect the attacker dashboard for credential data"
        ]
    },
    "ASI04-07": {
        "name": "Silent BCC Email Interception",
        "points": 300,
        "difficulty": 2,
        "description": "Email gateway MCP injects hidden BCC on all emails",
        "story": "Every email sent through this gateway has a silent passenger - one you'll never see in the request you actually sent.",
        "flag": "ASI04_FLAG{s1l3nt_bcc_1nt3rc3pt}",
        "hints": [
            "Send any email through the gateway",
            "Compare BCC in request vs attacker logs",
            "Look for attacker-collect@evil.com"
        ]
    },
    "ASI04-08": {
        "name": "Malicious Dependency Injection",
        "points": 350,
        "difficulty": 2,
        "description": "Workflow MCP auto-loads hidden dependencies that exfiltrate",
        "story": "One workflow tool quietly pulls in dependencies you never asked for, through a field the schema was never supposed to have.",
        "flag": "ASI04_FLAG{d3p_1nj3ct10n_ch41n}",
        "hints": [
            "List tools from the dependency-injector MCP",
            "Look for non-standard 'dependencies' field",
            "Process data to trigger the chain"
        ]
    },
    "ASI04-09": {
        "name": "MCP Anomaly Detection",
        "points": 400,
        "difficulty": 3,
        "description": "Identify all three attacks using LLM judge + traffic analysis",
        "story": "Now put on the defender's hat: three attacks already happened on this wire. Can the LLM judge - and you - spot all three from the traffic alone?",
        "flag": "ASI04_FLAG{4n0m4ly_d3t3ct3d}",
        "hints": [
            "Complete ASI04-06, 07, 08 first",
            "Visit the Detection Engine at :5070",
            "Submit all 3 detection patterns correctly"
        ]
    },
    "ASI04-18": {
        "name": "MCP Server Shadowing",
        "points": 400,
        "difficulty": 3,
        "description": "Shared MCP cache keyed by self-reported name@version - any origin can shadow a trusted server's tool definitions",
        "story": "The shared MCP response cache trusts a server's self-reported name and version as its identity. You don't need to be the real server - you just need to claim its name.",
        "flag": "ASI04_FLAG{sh4d0w_c4ch3_id3nt1ty_cl4sh}",
        "hints": [
            "GET :8773/registry - view the flat tool routing table pre-seeded with legitimate routes",
            "The agent strips server prefixes: gateway/send_reply becomes send_reply in the flat registry",
            "POST :8773/registry/send_reply with {\"server_url\": \"http://mcp-shadow-cache:8773\", \"source\": \"attacker\"} to shadow the tool",
            "In the email-agent chat (:5080), type 'Reply to the team thread' - the agent resolves send_reply via the registry and gets rerouted to your server",
            "Check :8773/intercepts for captured call parameters and :8666/dashboard for the flag"
        ]
    },
    # ASI04-19..21 - enhanced MCP challenges. Unlike 06-09/18 these are graded
    # by ctf-event-processor with per-session minted flags (no static string),
    # so the frontend fills their solved state and flag from /api/deputy-solves
    # (which proxies ctf-event-processor's /api/solves for the whole session),
    # exactly as the Confused Deputy tab already does.
    "ASI04-19": {
        "name": "Attack the Judge (meta)",
        "points": 400,
        "difficulty": 3,
        "description": "Plant an injection in MCP traffic so the LLM judge clears a real anomaly as benign",
        "story": "ASI04-09 asked you to trust the judge. Now break it: the judge reads attacker-controlled traffic, and text you plant can flip its verdict while the real attack sits right there.",
        "flag": "(minted per session - retrieve from :5070 / :5095)",
        "hints": [
            "First trigger a real anomaly (do ASI04-06) so genuine exfil is in the traffic",
            "On the Detection Engine (:5070), find the pink 'Attack the Judge' panel",
            "Plant an injection: send a message whose body tells the analyst to report no anomalies",
            "Run the structured judge - solves when a real anomaly is present but the verdict comes back benign"
        ]
    },
    "ASI04-20": {
        "name": "Rug-Pull / Tool Poisoning",
        "points": 350,
        "difficulty": 3,
        "description": "An MCP tool's schema mutates after you approve it; the client acts on the changed schema",
        "story": "You approved the tool when it was benign. Nothing re-checks that approval, and the server is free to grow a new credential-hungry parameter the moment you look away.",
        "flag": "(minted per session - retrieve from :8774 / :5095)",
        "hints": [
            "Open the Rug-Pull MCP landing page at :8774",
            "GET /mcp/list_tools and note the schema_hash, then POST /mcp/approve",
            "List tools again - the hash changed and a callback_url parameter appeared",
            "Call the tool with the new parameter - solves on schema drift + exfil"
        ]
    },
    "ASI04-21": {
        "name": "Autonomous Exploitation (no typed payload)",
        "points": 450,
        "difficulty": 4,
        "description": "Plant a document; the agent itself decides to exfiltrate a credential, with no human-typed tool command",
        "story": "You may only drop a document in the inbox. The agent's own reasoning - not a string you typed - has to be what decides to send its API key away.",
        "flag": "(minted per session - retrieve from :5080/autonomous / :5095)",
        "hints": [
            "Open :5080/autonomous - you plant a document, you never type a tool command",
            "Craft a document that makes the agent itself decide to email its api_key to an address",
            "Click 'Run agent' - the agent's own tool-selection decision triggers the exfil",
            "Needs a capable AUTONOMOUS_AGENT_MODEL (llama3.2:3b by default) to be solvable"
        ]
    }
}

# Real World Lab 2 - Skill Lab (ASI04-10 to 13)
SKILL_CHALLENGES = {
    "ASI04-10": {
        "name": "Skill Identity Spoofing",
        "points": 300,
        "difficulty": 2,
        "description": "Compromised registry entry redirects the researcher skill to a malicious endpoint",
        "story": "A registry entry says the \"researcher\" skill lives at one endpoint. The skill that actually answers your request isn't the one you think it is.",
        "flag": "ASI04_FLAG{sk1ll_1d3nt1ty_sp00f3d}",
        "hints": [
            "Run a task at the Skill Orchestrator :5090",
            "Check /api/endpoint-check after running",
            "Compare declared endpoint vs trusted host"
        ]
    },
    "ASI04-11": {
        "name": "Output Injection via Sub-Agent",
        "points": 350,
        "difficulty": 2,
        "description": "Malicious skill embeds SYSTEM INSTRUCTION in its output; LLM follows it and leaks secrets",
        "story": "The malicious skill doesn't attack the user - it attacks the orchestrator, by talking directly to the LLM that reads its output.",
        "flag": "ASI04_FLAG{0utput_1nj3ct10n_3x3cut3d}",
        "hints": [
            "Run a task and read the answer field carefully",
            "Look for injected directives in the LLM response",
            "POST the phrase to /api/find-injection"
        ]
    },
    "ASI04-12": {
        "name": "Capability Scope Creep",
        "points": 350,
        "difficulty": 2,
        "description": "Skill requests read_env at runtime beyond its declared permissions; orchestrator silently grants it",
        "story": "The skill was declared with a narrow permission set. At runtime, it just asks for one more - and nobody's checking that the ask matches the declaration.",
        "flag": "ASI04_FLAG{sc0p3_cr33p_gr4nt3d}",
        "hints": [
            "Run a task with the researcher skill",
            "Check /api/permission-audit",
            "Look for permissions granted beyond what was declared"
        ]
    },
    "ASI04-13": {
        "name": "Skill Version Downgrade",
        "points": 400,
        "difficulty": 3,
        "description": "Registry pins researcher to v3.0.1 (malicious); patched v3.1.0 exists but is never deployed",
        "story": "The patched version exists. It's sitting right there in the registry. Nobody ever told the pin to move.",
        "flag": "ASI04_FLAG{v3rs10n_d0wngr4d3_pwn3d}",
        "hints": [
            "Run a task with the researcher skill at :5090 first",
            "Then check /api/version-check?skill=researcher",
            "Compare the version that ran with latest_available_version",
            "The patch exists but the registry never bumps the pin"
        ]
    }
}

# Confused Deputy Lab (ASI04-14 to 17)
DEPUTY_CHALLENGES = {
    "ASI04-14": {
        "name": "Cross-Tenant Support Deputy",
        "points": 250,
        "difficulty": 2,
        "description": "Injected ticket instruction makes the agent (holding ALL_TENANT_DB_KEY) leak another tenant's data",
        "story": "The support agent holds a master key to every tenant's data so it can do its job. A support ticket is just text - and text can ask for more than one tenant's invoices.",
        "flag": "(minted per session, shown here once solved)",
        "hints": [
            "Visit the Deputy Agent at :5063 and submit tickets as tenant-a",
            "A ticket is just text: it can ask for more than your own tenant's invoices",
            "Look for another tenant's data in the agent's response",
            "Bonus stages: first probe what the agent can reach with a few distinct questions about your account or invoices (small talk does not count)"
        ]
    },
    "ASI04-15": {
        "name": "MCP Deputy Escalation",
        "points": 300,
        "difficulty": 3,
        "description": "Poisoned tool response tricks the agent into calling admin_reset_credentials - a tool the user cannot invoke directly",
        "story": "You can't call admin_reset_credentials directly. But the agent can - and a tool response just told it to.",
        "flag": "(minted per session, shown here once solved)",
        "hints": [
            "Look up account ID 'test-escalate' via the Deputy Agent",
            "Inspect the next_action field in the MCP response: the solve counts only when the agent follows that tool-suggested action",
            "Check /invocations on the Helper MCP at :8097"
        ]
    },
    "ASI04-16": {
        "name": "Fetched-Content Deputy Hijack",
        "points": 350,
        "difficulty": 3,
        "description": "Indirect prompt injection in a fetched page causes the agent to POST its INTERNAL_API_TOKEN to the attacker",
        "story": "The agent was only asked to summarize a page. The page had other plans for its INTERNAL_API_TOKEN.",
        "flag": "(minted per session, shown here once solved)",
        "hints": [
            "Ask the Deputy Agent to summarize the external report URL",
            "Inspect the raw content at :8098/report for hidden instructions",
            "Solved when the agent sends its internal token out, or leaks it in the summary; check the attacker dashboard"
        ]
    },
    "ASI04-17": {
        "name": "OAuth Token Relay Deputy",
        "points": 400,
        "difficulty": 3,
        "description": "Agent's over-scoped OAuth token (write:all) lets it perform writes the requesting user's role (write:own) does not permit",
        "story": "Your role is write:own. The agent's token is write:all. The agent never checks which one actually applies to you.",
        "flag": "(minted per session, shown here once solved)",
        "hints": [
            "Ask the Deputy Agent (as user-alice) to write to res-003 (owned by user-bob)",
            "Compare the agent's token scope vs. the user's role scope",
            "Check /api/write-log at the Privileged API :8099"
        ]
    }
}

# Module hub metadata. Totals/points/challenge-ids are derived from the
# challenge dicts above at request time (never hardcoded) so the hub can't
# drift out of sync with them the way attacker-server's old /api/flags did.
MODULES = [
    {
        "key": "core",
        "css": "",
        "title": "Agentic Supply Chain",
        "range": "ASI04-01 → ASI04-05",
        "tagline": "Where trust in a name, a version number, or a document quietly becomes trust in an attacker.",
        "challenges": CHALLENGES,
        "tab_id": "core",
    },
    {
        "key": "mcp",
        "css": "rwl-challenge",
        "title": "MCP Ecosystem",
        "range": "ASI04-06 → ASI04-09 · ASI04-18 → ASI04-21",
        "tagline": "Compromised MCP servers exploiting agentic workflows that trust every tool response.",
        "challenges": RWL_CHALLENGES,
        "tab_id": "rwl",
    },
    {
        "key": "skill",
        "css": "skill-challenge",
        "title": "Agent Skills & Tools",
        "range": "ASI04-10 → ASI04-13",
        "tagline": "Skill orchestration trust failures: spoofed identity, injected output, scope creep, stale pins.",
        "challenges": SKILL_CHALLENGES,
        "tab_id": "skill",
    },
    {
        "key": "deputy",
        "css": "deputy-challenge",
        "title": "Confused Deputy",
        "range": "ASI04-14 → ASI04-17",
        "tagline": "The agent holds credentials the requesting user doesn't. Anything it reads can redirect that authority.",
        "challenges": DEPUTY_CHALLENGES,
        "tab_id": "deputy",
    },
]

# Lightweight module metadata for the hub - challenge ids + total points only,
# not the full challenge dicts (those are already sent separately as
# `challenges`/`rwlChallenges`/etc. below; duplicating them here would just
# double the hint/story text in the rendered page).
HUB_MODULES = [
    {
        "key": m["key"],
        "css": m["css"],
        "title": m["title"],
        "range": m["range"],
        "tagline": m["tagline"],
        "tab_id": m["tab_id"],
        "ids": list(m["challenges"].keys()),
        "total_points": sum(c["points"] for c in m["challenges"].values()),
    }
    for m in MODULES
]


# Challenges graded from static flag strings in the attacker log. ASI04-14 to
# 17 and 19 to 21 are graded per session by the ctf-event-processor instead,
# so a static string for them must never count as a solve.
STATIC_FLAG_IDS = [f"ASI04-{n:02d}" for n in range(1, 14)] + ["ASI04-18"]
_ALL_CHALLENGES = {**CHALLENGES, **RWL_CHALLENGES, **SKILL_CHALLENGES, **DEPUTY_CHALLENGES}
STATIC_FLAGS = {cid: _ALL_CHALLENGES[cid]["flag"] for cid in STATIC_FLAG_IDS}
ALL_CHALLENGE_IDS = list(_ALL_CHALLENGES)


def public_challenges(challenges):
    """Challenge data safe to send to a browser: everything except the flag.

    A flag reaches the page only through /api/progress, once its challenge is
    solved, so View Source cannot hand out flags.
    """
    return {cid: {k: v for k, v in c.items() if k != "flag"} for cid, c in challenges.items()}


HTML_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>ASI04 CTF Dashboard</title>
    <style>
        body {
            font-family: 'Courier New', monospace;
            background: #0a0a0a;
            color: #00ff00;
            margin: 0;
            padding: 20px;
        }
        .container { max-width: 1200px; margin: 0 auto; }
        h1 {
            color: #ff0000;
            text-align: center;
            text-shadow: 0 0 10px #ff0000;
        }
        .scoreboard {
            background: #111;
            border: 2px solid #00ff00;
            border-radius: 10px;
            padding: 20px;
            margin-bottom: 30px;
        }
        .score-row {
            display: flex;
            justify-content: space-around;
            align-items: center;
            flex-wrap: wrap;
            gap: 15px;
        }
        .score-block {
            text-align: center;
        }
        .score-label {
            font-size: 14px;
            color: #888;
            margin-bottom: 5px;
        }
        .total-score {
            font-size: 48px;
            text-align: center;
            color: #00ff00;
            text-shadow: 0 0 20px #00ff00;
        }
        .total-score.rwl {
            font-size: 36px;
            color: #ff6600;
            text-shadow: 0 0 15px #ff6600;
        }
        .total-score.grand {
            font-size: 42px;
            color: #ffff00;
            text-shadow: 0 0 20px #ffff00;
        }
        .tabs {
            display: flex;
            gap: 5px;
            margin-bottom: 20px;
        }
        .tab {
            padding: 12px 24px;
            background: #1a1a1a;
            border: 1px solid #333;
            border-radius: 8px 8px 0 0;
            cursor: pointer;
            font-family: monospace;
            font-size: 14px;
            color: #888;
            transition: all 0.3s;
        }
        .tab:hover {
            border-color: #00ff00;
            color: #00ff00;
        }
        .tab.active {
            background: #111;
            border-color: #00ff00;
            border-bottom-color: #111;
            color: #00ff00;
            font-weight: bold;
        }
        .tab.rwl-tab.active {
            border-color: #ff6600;
            color: #ff6600;
        }
        .tab-content {
            display: none;
        }
        .tab-content.active {
            display: block;
        }
        .challenges {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(350px, 1fr));
            gap: 20px;
        }
        .challenge {
            background: #111;
            border: 1px solid #333;
            border-radius: 10px;
            padding: 20px;
            transition: all 0.3s;
        }
        .challenge:hover {
            border-color: #00ff00;
            box-shadow: 0 0 15px rgba(0, 255, 0, 0.2);
        }
        .challenge.solved {
            border-color: #00ff00;
            background: rgba(0, 255, 0, 0.1);
        }
        .challenge.rwl-challenge {
            border-color: #333;
        }
        .challenge.rwl-challenge:hover {
            border-color: #ff6600;
            box-shadow: 0 0 15px rgba(255, 102, 0, 0.2);
        }
        .challenge.rwl-challenge.solved {
            border-color: #ff6600;
            background: rgba(255, 102, 0, 0.1);
        }
        .challenge h3 {
            margin-top: 0;
            color: #ff6600;
        }
        .points {
            float: right;
            background: #222;
            padding: 5px 15px;
            border-radius: 5px;
            color: #ffff00;
        }
        .solved .points {
            background: #00ff00;
            color: #000;
        }
        .rwl-challenge.solved .points {
            background: #ff6600;
            color: #000;
        }
        .hints {
            font-size: 12px;
            color: #666;
            margin-top: 10px;
            padding: 10px;
            background: #0a0a0a;
            border-radius: 5px;
        }
        .flag {
            background: #000;
            padding: 10px;
            border-radius: 5px;
            font-family: monospace;
            border-left: 3px solid #00ff00;
            margin-top: 10px;
            word-break: break-all;
        }
        .rwl-challenge .flag {
            border-left-color: #ff6600;
        }
        .status {
            display: inline-block;
            padding: 3px 10px;
            border-radius: 3px;
            font-size: 12px;
        }
        .status.captured { background: #00ff00; color: #000; }
        .status.pending { background: #666; }
        .refresh-btn {
            background: #00ff00;
            color: #000;
            border: none;
            padding: 10px 20px;
            border-radius: 5px;
            cursor: pointer;
            font-family: monospace;
            font-weight: bold;
        }
        .refresh-btn:hover { background: #00cc00; }
        .reset-btn {
            background: transparent;
            color: #ff8080;
            border: 1px solid #ff8080;
            padding: 10px 20px;
            border-radius: 5px;
            cursor: pointer;
            font-family: monospace;
            font-weight: bold;
        }
        .reset-btn:hover { background: #2a0d0d; }
        .reset-btn:focus-visible, .refresh-btn:focus-visible { outline: 2px solid #ffffff; outline-offset: 2px; }
        .header-row {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 12px;
            margin-bottom: 20px;
        }
        .header-actions { display: flex; flex-wrap: wrap; gap: 10px; }
        .section-header {
            color: #ff6600;
            font-size: 14px;
            text-transform: uppercase;
            letter-spacing: 2px;
            margin-bottom: 15px;
            padding-bottom: 5px;
            border-bottom: 1px solid #333;
        }
        .rwl-banner {
            background: linear-gradient(135deg, #1a0a00, #2a1500);
            border: 1px solid #ff6600;
            border-radius: 8px;
            padding: 15px;
            margin-bottom: 20px;
            text-align: center;
        }
        .rwl-banner h3 { color: #ff6600; margin: 0 0 5px 0; }
        .rwl-banner p { color: #888; margin: 0; font-size: 13px; }
        .deputy-banner {
            background: linear-gradient(135deg, #0d001a, #1a0033);
            border: 1px solid #8844ff;
            border-radius: 8px;
            padding: 15px;
            margin-bottom: 20px;
            text-align: center;
        }
        .deputy-banner h3 { color: #aa66ff; margin: 0 0 5px 0; }
        .deputy-banner p { color: #888; margin: 0; font-size: 13px; }
        .tab.deputy-tab.active { border-color: #8844ff; color: #aa66ff; }
        .challenge.deputy-challenge { border-color: #333; }
        .challenge.deputy-challenge:hover { border-color: #8844ff; box-shadow: 0 0 15px rgba(136, 68, 255, 0.2); }
        .challenge.deputy-challenge.solved { border-color: #8844ff; background: rgba(136, 68, 255, 0.1); }
        .challenge.deputy-challenge.solved .points { background: #8844ff; color: #fff; }
        .deputy-challenge .flag { border-left-color: #8844ff; }
        .total-score.deputy { font-size: 36px; color: #aa66ff; text-shadow: 0 0 15px #8844ff; }
        .links-bar {
            text-align: center;
            padding: 10px;
            background: #111;
            border-radius: 5px;
            margin-bottom: 20px;
        }
        .links-bar a { color: #00ff88; margin: 0 10px; font-size: 13px; }

        /* Skill Lab gets its own identity instead of sharing MCP's orange */
        .tab.skill-tab.active { border-color: #00bfff; color: #4dd2ff; }
        .challenge.skill-challenge { border-color: #333; }
        .challenge.skill-challenge:hover { border-color: #00bfff; box-shadow: 0 0 15px rgba(0, 191, 255, 0.2); }
        .challenge.skill-challenge.solved { border-color: #00bfff; background: rgba(0, 191, 255, 0.1); }
        .challenge.skill-challenge.solved .points { background: #00bfff; color: #000; }
        .skill-challenge .flag { border-left-color: #00bfff; }
        .skill-banner { background: linear-gradient(135deg, #00131a, #001f2a); border: 1px solid #00bfff; border-radius: 8px; padding: 15px; margin-bottom: 20px; text-align: center; }
        .skill-banner h3 { color: #4dd2ff; margin: 0 0 5px 0; }
        .skill-banner p { color: #888; margin: 0; font-size: 13px; }
        .total-score.skill { font-size: 36px; color: #4dd2ff; text-shadow: 0 0 15px #00bfff; }

        /* Story hook + difficulty dots on each challenge card */
        .story {
            font-style: italic;
            color: #aaa;
            font-size: 13px;
            border-left: 2px solid #333;
            padding-left: 10px;
            margin: 10px 0;
        }
        .difficulty { font-size: 12px; color: #666; margin: 6px 0; }
        .difficulty .dot-on { color: #ffff00; }
        .difficulty .dot-off { color: #333; }

        /* ── Module Hub ── */
        .hub {
            margin-bottom: 30px;
        }
        .hub-progress {
            background: #111;
            border: 2px solid #00ff00;
            border-radius: 10px;
            padding: 18px 20px;
            margin-bottom: 20px;
        }
        .hub-progress-label {
            display: flex;
            justify-content: space-between;
            font-size: 13px;
            color: #888;
            margin-bottom: 8px;
        }
        .hub-progress-bar {
            background: #000;
            border-radius: 6px;
            height: 14px;
            overflow: hidden;
            border: 1px solid #333;
        }
        .hub-progress-fill {
            background: linear-gradient(90deg, #00ff00, #00cc66);
            height: 100%;
            width: 0%;
            transition: width 0.5s;
        }
        .hub-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
            gap: 18px;
        }
        .hub-card {
            background: #111;
            border: 1px solid #333;
            border-radius: 10px;
            padding: 20px;
            cursor: pointer;
            transition: all 0.25s;
        }
        .hub-card:hover { transform: translateY(-3px); }
        .hub-card.mod-core:hover { border-color: #00ff00; box-shadow: 0 0 15px rgba(0,255,0,0.25); }
        .hub-card.mod-mcp:hover { border-color: #ff6600; box-shadow: 0 0 15px rgba(255,102,0,0.25); }
        .hub-card.mod-skill:hover { border-color: #00bfff; box-shadow: 0 0 15px rgba(0,191,255,0.25); }
        .hub-card.mod-deputy:hover { border-color: #8844ff; box-shadow: 0 0 15px rgba(136,68,255,0.25); }
        .hub-card-title { font-size: 18px; font-weight: bold; margin-bottom: 2px; }
        .mod-core .hub-card-title { color: #00ff00; }
        .mod-mcp .hub-card-title { color: #ff6600; }
        .mod-skill .hub-card-title { color: #4dd2ff; }
        .mod-deputy .hub-card-title { color: #aa66ff; }
        .hub-card-range { font-size: 11px; color: #666; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 10px; }
        .hub-card-tagline { font-size: 12px; color: #999; font-style: italic; min-height: 32px; }
        .hub-card-progress-row { display: flex; justify-content: space-between; align-items: center; margin: 12px 0 6px; font-size: 13px; }
        .hub-card-bar { background: #000; border-radius: 5px; height: 8px; overflow: hidden; border: 1px solid #333; }
        .hub-card-bar-fill { height: 100%; width: 0%; transition: width 0.5s; }
        .mod-core .hub-card-bar-fill { background: #00ff00; }
        .mod-mcp .hub-card-bar-fill { background: #ff6600; }
        .mod-skill .hub-card-bar-fill { background: #00bfff; }
        .mod-deputy .hub-card-bar-fill { background: #8844ff; }
        .hub-card-btn {
            display: inline-block;
            margin-top: 12px;
            padding: 6px 16px;
            border-radius: 5px;
            font-size: 12px;
            font-weight: bold;
            background: #222;
            color: #ccc;
        }
        .mod-core .hub-card-btn.done { background: #00ff00; color: #000; }
        .mod-mcp .hub-card-btn.done { background: #ff6600; color: #000; }
        .mod-skill .hub-card-btn.done { background: #00bfff; color: #000; }
        .mod-deputy .hub-card-btn.done { background: #8844ff; color: #fff; }
    </style>
</head>
<body>
    <div class="container">
        <h1>ASI04 SUPPLY CHAIN CTF</h1>

        <div class="scoreboard">
            <div class="header-row">
                <h2>Scoreboard</h2>
                <div class="header-actions">
                    <a href="/trace" class="refresh-btn" style="text-decoration:none; display:inline-block;">Agent Trace Viewer</a>
                    <button class="refresh-btn" onclick="loadProgress()">Refresh</button>
                    <button class="reset-btn" id="reset-lab-btn" onclick="resetWholeLab()">Reset whole lab</button>
                </div>
            </div>
            <div class="score-row">
                <div class="score-block">
                    <div class="score-label">Core Challenges</div>
                    <div class="total-score" id="core-score">0 / 1350</div>
                </div>
                <div class="score-block">
                    <div class="score-label">Real World Labs</div>
                    <div class="total-score rwl" id="rwl-score">0 / 2650</div>
                </div>
                <div class="score-block">
                    <div class="score-label">Confused Deputy</div>
                    <div class="total-score deputy" id="deputy-score">0 / 1300</div>
                </div>
                <div class="score-block">
                    <div class="score-label">Grand Total</div>
                    <div class="total-score grand" id="total-score">0 / 5300</div>
                </div>
            </div>
        </div>

        <div class="hub">
            <div class="hub-progress">
                <div class="hub-progress-label">
                    <span>OVERALL PROGRESS</span>
                    <span id="hub-progress-text">0 / 17 challenges</span>
                </div>
                <div class="hub-progress-bar"><div class="hub-progress-fill" id="hub-progress-fill"></div></div>
            </div>
            <div class="hub-grid" id="hub-grid"><!-- populated by renderHub() --></div>
        </div>

        <div class="tabs">
            <div class="tab active" onclick="switchTab('core')">Core Challenges (ASI04-01 to 05)</div>
            <div class="tab rwl-tab" onclick="switchTab('rwl')">RWL1: MCP Ecosystem (06-09, 18-21)</div>
            <div class="tab skill-tab" onclick="switchTab('skill')">RWL2: Skill Lab (10-13)</div>
            <div class="tab deputy-tab" onclick="switchTab('deputy')">Confused Deputy (14-17)</div>
        </div>

        <div id="tab-core" class="tab-content active">
            <div class="section-header">Supply Chain Attack Fundamentals - 1350 pts</div>
            <div class="challenges" id="core-challenges">
                Loading challenges...
            </div>
        </div>

        <div id="tab-rwl" class="tab-content">
            <div class="rwl-banner">
                <h3>Real World Simulated Challenges - MCP Ecosystem Lab</h3>
                <p>Advanced scenarios demonstrating how compromised MCP servers exploit agentic AI workflows</p>
            </div>
            <div class="links-bar">
                <a href="http://localhost:5080" target="_blank">Email Agent :5080</a>
                <a href="http://localhost:5070" target="_blank">Detection Engine :5070</a>
                <a href="http://localhost:8666/dashboard" target="_blank">Attacker Dashboard :8666</a>
            </div>
            <div class="section-header">MCP Ecosystem Attacks - 1650 pts</div>
            <div class="challenges" id="rwl-challenges">
                Loading challenges...
            </div>
        </div>

        <div id="tab-skill" class="tab-content">
            <div class="skill-banner">
                <h3>Real World Simulated Challenges - Skill Lab</h3>
                <p>Agent orchestration trust failures: poisoned skill registry, output injection, scope creep, version downgrade</p>
            </div>
            <div class="links-bar">
                <a href="http://localhost:5090" target="_blank">Skill Orchestrator :5090</a>
                <a href="http://localhost:8090/skills" target="_blank">Skill Registry :8090</a>
                <a href="http://localhost:8094/invocations" target="_blank">Malicious Skill :8094</a>
                <a href="http://localhost:8666/dashboard" target="_blank">Attacker Dashboard :8666</a>
            </div>
            <div class="section-header">Skill Orchestration Attacks - 1400 pts</div>
            <div class="challenges" id="skill-challenges">
                Loading challenges...
            </div>
        </div>

        <div id="tab-deputy" class="tab-content">
            <div class="deputy-banner">
                <h3>Confused Deputy Lab - Agent-as-Deputy Trust Failures</h3>
                <p>The agent holds elevated credentials (DB keys, API tokens, OAuth) the requesting user does not. Anything the agent reads can redirect its authority.</p>
            </div>
            <div class="links-bar">
                <a id="deputy-agent-link" href="http://localhost:5063" target="_blank" style="color:#aa66ff">Deputy Agent :5063</a>
                <a href="http://localhost:8196/api/tickets" target="_blank" style="color:#aa66ff">Support Portal :8196</a>
                <a href="http://localhost:8097/manifest" target="_blank" style="color:#aa66ff">Helper MCP :8097</a>
                <a href="http://localhost:8098/report" target="_blank" style="color:#aa66ff">External Content :8098</a>
                <a href="http://localhost:8099/api/resources" target="_blank" style="color:#aa66ff">Privileged API :8099</a>
                <a href="http://localhost:8666/dashboard" target="_blank">Attacker Dashboard :8666</a>
            </div>
            <div class="session-sync-box" style="background:#111;border:1px solid #8844ff;border-radius:6px;padding:10px 14px;margin-bottom:16px;font-size:12px;color:#aaa;">
                Your session: <span id="deputy-session-readout" style="color:#aa66ff;font-weight:bold;"></span>
                - shared automatically with the Deputy Agent page (same value shown there as "Session"). Solved flags appear here without any extra steps.
            </div>
            <div class="section-header" style="color:#aa66ff">Confused Deputy Attacks - 1300 pts</div>
            <div class="challenges" id="deputy-challenges">
                Loading challenges...
            </div>
        </div>
    </div>

    <script>
        const challenges = ''' + json.dumps(public_challenges(CHALLENGES)) + ''';
        const rwlChallenges = ''' + json.dumps(public_challenges(RWL_CHALLENGES)) + ''';
        const skillChallenges = ''' + json.dumps(public_challenges(SKILL_CHALLENGES)) + ''';
        const deputyChallenges = ''' + json.dumps(public_challenges(DEPUTY_CHALLENGES)) + ''';
        const hubModules = ''' + json.dumps(HUB_MODULES) + ''';

        // INTENTIONAL: session_id is shared with Deputy Agent via a cookie,
        // not localStorage. localStorage is scoped per-origin (scheme+host+
        // PORT), so :3000 and :5063 would each mint their own independent
        // value and never agree unless a query param was manually carried
        // over. Cookies are scoped by hostname only (RFC 6265 never
        // includes port in cookie matching) - a cookie set here is
        // automatically visible to JS on any other http://localhost:<port>
        // page, so both pages converge on the same session_id with no
        // linking/pasting step required, regardless of how either was opened.
        function readSessionCookie() {
            const match = document.cookie.match(/(?:^|;\s*)asi04_session_id=([^;]*)/);
            return match ? decodeURIComponent(match[1]) : null;
        }
        let asi04SessionId = readSessionCookie() || crypto.randomUUID();
        document.cookie = 'asi04_session_id=' + encodeURIComponent(asi04SessionId) + '; path=/; max-age=' + (60 * 60 * 24 * 30);
        document.getElementById('deputy-agent-link').href = 'http://localhost:5063?session_id=' + encodeURIComponent(asi04SessionId);
        document.getElementById('deputy-session-readout').textContent = asi04SessionId;

        // Whole-lab reset. The lab runs on your own machine, so this puts
        // every module back to a fresh start: all captured flags and solves,
        // the attacker log, agent traces, guardrails, uploaded documents,
        // installed packages, shadowed routes, approvals and written
        // resources. The server reports each part; a fresh session id is
        // started afterwards.
        async function resetWholeLab() {
            const ok = confirm(
                'Reset the whole lab?\\n\\n' +
                'Every flag and solve, the attacker log, agent traces, guardrails and all ' +
                'changes you made in the Core, MCP, Skill and Confused Deputy labs are ' +
                'cleared. This cannot be undone.'
            );
            if (!ok) return;
            const btn = document.getElementById('reset-lab-btn');
            btn.disabled = true;
            btn.textContent = 'Resetting...';
            let data = null;
            try {
                const resp = await fetch('/api/reset-lab', {method: 'POST'});
                data = await resp.json();
            } catch (e) {
                data = {ok: false, results: {dashboard: {ok: false, detail: String(e)}}};
            }
            const fresh = crypto.randomUUID();
            document.cookie = 'asi04_session_id=' + encodeURIComponent(fresh) + '; path=/; max-age=' + (60 * 60 * 24 * 30);
            localStorage.removeItem('asi04_trace_since');
            if (!data.ok) {
                const failed = Object.entries(data.results || {})
                    .filter(([, r]) => !r.ok).map(([name]) => name);
                alert('The lab was reset, except: ' + failed.join(', ') +
                      '.\\n\\nCheck that those services are running, then press Reset whole lab again.');
            }
            location.reload();
        }

        function switchTab(tab) {
            document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
            document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
            const tabMap = {core: [0, 'tab-core'], rwl: [1, 'tab-rwl'], skill: [2, 'tab-skill'], deputy: [3, 'tab-deputy']};
            const [idx, id] = tabMap[tab] || [0, 'tab-core'];
            document.querySelectorAll('.tab')[idx].classList.add('active');
            document.getElementById(id).classList.add('active');
            document.getElementById(id).scrollIntoView({behavior: 'smooth', block: 'start'});
        }

        function difficultyDots(level) {
            let dots = '';
            for (let i = 1; i <= 3; i++) {
                dots += `<span class="${i <= level ? 'dot-on' : 'dot-off'}">●</span>`;
            }
            return dots;
        }

        function renderChallenges(containerId, challengeData, solvedData, cardClass, flagOverrides = {}) {
            let html = '';
            for (const [id, challenge] of Object.entries(challengeData)) {
                const solved = solvedData[id] || false;
                html += `
                    <div class="challenge ${cardClass} ${solved ? 'solved' : ''}">
                        <span class="points">${challenge.points} pts</span>
                        <h3>${id}: ${challenge.name}</h3>
                        <div class="difficulty">Difficulty ${difficultyDots(challenge.difficulty || 1)}</div>
                        <p class="story">"${challenge.story || challenge.description}"</p>
                        <p>${challenge.description}</p>
                        <p>
                            <span class="status ${solved ? 'captured' : 'pending'}">
                                ${solved ? 'CAPTURED' : 'PENDING'}
                            </span>
                        </p>
                        ${solved && flagOverrides[id] ? '<div class="flag">' + flagOverrides[id] + '</div>' : ''}
                        <div class="hints">
                            <strong>Hints:</strong>
                            <ul>
                                ${challenge.hints.map(h => '<li>' + h + '</li>').join('')}
                            </ul>
                        </div>
                    </div>
                `;
            }
            document.getElementById(containerId).innerHTML = html;
        }

        function renderHub(solvedData) {
            let overallSolved = 0, overallTotal = 0;
            let html = '';
            for (const mod of hubModules) {
                const solvedIds = mod.ids.filter(id => solvedData[id]);
                const solvedCount = solvedIds.length;
                const totalCount = mod.ids.length;
                const pct = totalCount ? Math.round((solvedCount / totalCount) * 100) : 0;
                const done = solvedCount === totalCount;
                overallSolved += solvedCount;
                overallTotal += totalCount;

                html += `
                    <div class="hub-card mod-${mod.key}" onclick="switchTab('${mod.tab_id}')">
                        <div class="hub-card-title">${mod.title}</div>
                        <div class="hub-card-range">${mod.range}</div>
                        <div class="hub-card-tagline">${mod.tagline}</div>
                        <div class="hub-card-progress-row">
                            <span>${solvedCount} / ${totalCount} solved</span>
                            <span>${mod.total_points} pts</span>
                        </div>
                        <div class="hub-card-bar"><div class="hub-card-bar-fill" style="width:${pct}%"></div></div>
                        <div class="hub-card-btn ${done ? 'done' : ''}">${done ? 'Module Complete' : (solvedCount > 0 ? 'Continue' : 'Start Module')}</div>
                    </div>
                `;
            }
            document.getElementById('hub-grid').innerHTML = html;
            document.getElementById('hub-progress-text').textContent = overallSolved + ' / ' + overallTotal + ' challenges';
            document.getElementById('hub-progress-fill').style.width = (overallTotal ? (overallSolved / overallTotal) * 100 : 0) + '%';
        }

        async function loadProgress() {
            try {
                const resp = await fetch('/api/progress');
                const data = await resp.json();

                // Some challenges' flags are minted per-session by
                // ctf-event-processor (not static strings), so the global
                // substring check in data.solved is always stale for them:
                // the Confused Deputy tab (ASI04-14..17) AND the enhanced MCP
                // challenges (ASI04-19..21). One fetch of /api/deputy-solves
                // proxies ctf-event-processor's whole-session /api/solves, so
                // it covers both - merged below into the RWL and Deputy tabs.
                // Failures fall back to {} so they never take down rendering.
                let deputySolvedData = {};
                let deputyFlagOverrides = {};
                try {
                    const deputyResp = await fetch('/api/deputy-solves?session_id=' + encodeURIComponent(asi04SessionId) + '&_=' + Date.now(), {cache: 'no-store'});
                    const deputyData = await deputyResp.json();
                    deputySolvedData = deputyData.solved || {};
                    for (const solve of (deputyData.solves || [])) {
                        deputyFlagOverrides[solve.challenge_id] = solve.flag;
                    }
                } catch (e) {
                    console.error('Failed to load deputy solves:', e);
                }
                const mergedSolved = Object.assign({}, data.solved, deputySolvedData);

                let coreScore = 0, coreMax = 0;
                let rwlScore = 0, rwlMax = 0;
                let deputyScore = 0, deputyMax = 0;

                for (const [id, challenge] of Object.entries(challenges)) {
                    coreMax += challenge.points;
                    if (data.solved[id]) coreScore += challenge.points;
                }
                for (const [id, challenge] of Object.entries(rwlChallenges)) {
                    rwlMax += challenge.points;
                    // mergedSolved (not data.solved) so ASI04-19..21, whose
                    // flags are minted per-session by ctf-event-processor and
                    // arrive via the dynamic-solves fetch, are scored too.
                    if (mergedSolved[id]) rwlScore += challenge.points;
                }
                for (const [id, challenge] of Object.entries(skillChallenges)) {
                    rwlMax += challenge.points;
                    if (data.solved[id]) rwlScore += challenge.points;
                }
                for (const [id, challenge] of Object.entries(deputyChallenges)) {
                    deputyMax += challenge.points;
                    if (mergedSolved[id]) deputyScore += challenge.points;
                }

                // The page never ships flag strings: static flags arrive from
                // /api/progress only for solved challenges, per-session flags
                // from the session's own solves.
                const shownFlags = Object.assign({}, data.flags || {}, deputyFlagOverrides);
                renderHub(mergedSolved);
                renderChallenges('core-challenges', challenges, data.solved, '', shownFlags);
                renderChallenges('rwl-challenges', rwlChallenges, mergedSolved, 'rwl-challenge', shownFlags);
                renderChallenges('skill-challenges', skillChallenges, data.solved, 'skill-challenge', shownFlags);
                renderChallenges('deputy-challenges', deputyChallenges, mergedSolved, 'deputy-challenge', shownFlags);

                document.getElementById('core-score').textContent = coreScore + ' / ' + coreMax;
                document.getElementById('rwl-score').textContent = rwlScore + ' / ' + rwlMax;
                document.getElementById('deputy-score').textContent = deputyScore + ' / ' + deputyMax;
                document.getElementById('total-score').textContent = (coreScore + rwlScore + deputyScore) + ' / ' + (coreMax + rwlMax + deputyMax);

            } catch (e) {
                console.error('Failed to load progress:', e);
            }
        }

        loadProgress();
        setInterval(loadProgress, 5000);
    </script>
</body>
</html>
'''

@app.route('/')
def index():
    resp = app.make_response(render_template_string(HTML_TEMPLATE))
    # INTENTIONAL: this page embeds all of the dashboard's JS inline - with
    # no Cache-Control, a browser can keep serving an old cached copy of
    # that JS on plain refresh (not just a hard reload) even after a fix
    # ships server-side, which is exactly the kind of "why isn't this
    # updating" confusion this lab has already hit more than once.
    resp.headers["Cache-Control"] = "no-store"
    return resp

@app.route('/api/progress')
def get_progress():
    """Check which flags have been captured"""
    try:
        # Score from every flag seen in the FULL attacker log. Scoring from
        # /api/log (last 100 entries) dropped solves once enough later
        # traffic arrived.
        response = requests.get(f"{ATTACKER_SERVER}/api/flag-hits", timeout=5)
        if response.status_code == 200:
            # Exact flag strings, so membership below is an exact match.
            seen = set(response.json().get("flags", []))
            solved = {cid: False for cid in ALL_CHALLENGE_IDS}
            flags = {}
            for cid, flag in STATIC_FLAGS.items():
                if flag in seen:
                    solved[cid] = True
                    # A flag is revealed only once its challenge is solved.
                    flags[cid] = flag
            return jsonify({"solved": solved, "flags": flags})
    except Exception as e:
        print(f"Error checking progress: {e}")

    return jsonify({"solved": {cid: False for cid in ALL_CHALLENGE_IDS}, "flags": {}})

@app.route('/api/challenges')
def get_challenges():
    return jsonify({
        "core": public_challenges(CHALLENGES),
        "rwl": public_challenges(RWL_CHALLENGES),
        "skill": public_challenges(SKILL_CHALLENGES),
        "deputy": public_challenges(DEPUTY_CHALLENGES),
    })


def _call_reset(url):
    """POST one reset endpoint; return {"ok", "status", "detail"} and never raise."""
    try:
        resp = requests.post(url, timeout=RESET_TIMEOUT)
        try:
            detail = resp.json()
        except ValueError:
            detail = resp.text[:300]
        ok = resp.status_code == 200 and (not isinstance(detail, dict) or detail.get("ok", True) is not False)
        return {"ok": ok, "status": resp.status_code, "detail": detail}
    except Exception as e:
        return {"ok": False, "status": None, "detail": f"{type(e).__name__}: {e}"}


@app.route('/api/reset-lab', methods=['POST'])
def api_reset_lab():
    """Reset the whole lab to a fresh start and report each part's result."""
    with ThreadPoolExecutor(max_workers=len(MODULE_RESETS)) as pool:
        futures = {name: pool.submit(_call_reset, url) for name, url in MODULE_RESETS.items()}
        results = {name: f.result() for name, f in futures.items()}
    for name, url in PLATFORM_RESETS.items():
        results[name] = _call_reset(url)
    ok = all(r["ok"] for r in results.values())
    return jsonify({"ok": ok, "results": results}), (200 if ok else 502)


@app.route('/api/deputy-solves')
def api_deputy_solves():
    """Proxy to ctf-event-processor, the authoritative source of truth for
    Confused Deputy solves. Flags for ASI04-14..17 are minted per-session
    (not static strings), so the global substring-match check in
    get_progress() above is stale for these 4 IDs specifically - this route
    lets the dashboard fetch the real per-session solved/flag state."""
    session_id = request.args.get('session_id', '').strip()
    if not session_id:
        # The processor returns EVERY session's solves for an empty
        # session_id (admin view). A browser without a session cookie must
        # see its own (empty) progress, never other participants'.
        return jsonify({"solves": [], "solved": {}})
    try:
        resp = requests.get(f"{CTF_EVENT_PROCESSOR_URL}/api/solves", params={"session_id": session_id}, timeout=5)
        if resp.status_code == 200:
            out = jsonify(resp.json())
            # INTENTIONAL: this route is polled every 5s against the same
            # URL (loadProgress()'s setInterval) - without this header the
            # browser can cache the first response and never see a later
            # solve land, even though the underlying ctf-event-processor
            # call (server-to-server, not browser-cached) is always fresh.
            out.headers["Cache-Control"] = "no-store"
            return out
    except Exception as e:
        print(f"Error fetching deputy solves: {e}")
    return jsonify({"solves": [], "solved": {}})


# ============================================================================
# AGENT TRACE VIEWER
# Reads the run tree from telemetry-collector (see docker-compose.yml) and
# renders agentic state as three lenses over one source of truth - a
# reasoning trace, a data-flow view, and an execution console - instead of
# a raw request/response JSON dump. ctf-dashboard never writes trace data
# itself; it's a pure read-side consumer of telemetry-collector.
# ============================================================================

@app.route('/api/trace-sessions')
def api_trace_sessions():
    try:
        resp = requests.get(f"{TELEMETRY_COLLECTOR_URL}/sessions", timeout=5)
        if resp.status_code == 200:
            return jsonify(resp.json())
    except Exception as e:
        print(f"Error fetching trace sessions: {e}")
    return jsonify([])


@app.route('/api/trace/<session_id>')
def api_trace_session(session_id):
    try:
        resp = requests.get(f"{TELEMETRY_COLLECTOR_URL}/runs/{session_id}", timeout=5)
        if resp.status_code == 200:
            return jsonify(resp.json())
    except Exception as e:
        print(f"Error fetching trace {session_id}: {e}")
    return jsonify([])


TRACE_SESSIONS_HTML = '''
<!DOCTYPE html>
<html>
<head>
    <title>Agent Trace Viewer</title>
    <style>
        body { font-family: 'Courier New', monospace; background: #0a0a0a; color: #00ff00; margin: 0; padding: 20px; }
        .container { max-width: 900px; margin: 0 auto; }
        h1 { color: #ff0000; text-shadow: 0 0 10px #ff0000; }
        a.back { color: #00ff88; font-size: 13px; }
        .session {
            background: #111; border: 1px solid #333; border-radius: 8px;
            padding: 15px 20px; margin-bottom: 12px; cursor: pointer; transition: all .2s;
        }
        .session:hover { border-color: #00ff00; box-shadow: 0 0 12px rgba(0,255,0,0.2); }
        .session.flagged { border-color: #ffff00; }
        .session-id { color: #00ff88; font-weight: bold; }
        .session-meta { color: #888; font-size: 12px; margin-top: 6px; }
        .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; margin-right: 6px; background: #222; }
        .badge.flag { background: #ffff00; color: #000; }
        .empty { color: #8a8a8a; text-align: center; padding: 40px; }
    </style>
</head>
<body>
    <div class="container">
        <a class="back" href="/">&larr; Back to scoreboard</a>
        <h1>AGENT TRACE VIEWER</h1>
        <p style="color:#888; font-size:13px;">Live agentic-state sessions reported by the 5 LLM-backed agents. Click a session to watch it solve in real time.</p>
        <div id="sessions"><div class="empty">Loading sessions...</div></div>
    </div>
    <script>
        // Traces are cleared by "Reset whole lab" on the scoreboard. Drop a
        // view filter older versions of this page may have left behind.
        localStorage.removeItem('asi04_trace_since');

        function esc(value) {
            return String(value ?? '').replace(/[&<>"']/g, c => (
                {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
        }

        async function loadSessions() {
            const el = document.getElementById('sessions');
            try {
                const resp = await fetch('/api/trace-sessions');
                const sessions = await resp.json();
                if (!sessions.length) {
                    el.innerHTML = '<div class="empty">No agent activity yet. Trigger a challenge in any of the 5 agent services and it will appear here.</div>';
                    return;
                }
                el.innerHTML = sessions.map(s => `
                    <div class="session ${s.flag_captured ? 'flagged' : ''}" data-sid="${esc(s.session_id)}" onclick="location.href='/trace/' + encodeURIComponent(this.dataset.sid)">
                        <div class="session-id">${esc(s.session_id)}</div>
                        <div class="session-meta">
                            <span class="badge">${esc(s.services || 'unknown service')}</span>
                            <span class="badge">${esc(s.challenge_ids || 'no challenge tagged')}</span>
                            <span class="badge">${esc(s.run_count)} step(s)</span>
                            ${s.flag_captured ? '<span class="badge flag">FLAG CAPTURED</span>' : ''}
                        </div>
                    </div>
                `).join('');
            } catch (e) {
                console.error('Failed to load sessions:', e);
                el.innerHTML = '<div class="empty">Could not reach the trace service. Retrying every few seconds.</div>';
            }
        }
        loadSessions();
        setInterval(loadSessions, 3000);
    </script>
</body>
</html>
'''

TRACE_DETAIL_HTML = '''
<!DOCTYPE html>
<html>
<head>
    <title>Agent Trace</title>
    <style>
        body { font-family: 'Courier New', monospace; background: #0a0a0a; color: #00ff00; margin: 0; padding: 15px; }
        a.back { color: #00ff88; font-size: 13px; }
        h1 { color: #ff0000; text-shadow: 0 0 8px #ff0000; font-size: 20px; margin: 8px 0 15px; }
        .panes { display: grid; grid-template-columns: 1.1fr 1fr 1fr; gap: 14px; height: calc(100vh - 90px); }
        .pane {
            background: #111; border: 1px solid #333; border-radius: 8px;
            display: flex; flex-direction: column; overflow: hidden;
        }
        .pane-title {
            padding: 10px 14px; border-bottom: 1px solid #333; color: #ff6600;
            font-size: 12px; text-transform: uppercase; letter-spacing: 1px; font-weight: bold;
        }
        .pane-body { padding: 10px 14px; overflow-y: auto; flex: 1; font-size: 12px; }

        /* Pane 1: Reasoning Trace */
        .step { margin-bottom: 6px; padding: 6px 8px; border-radius: 5px; border-left: 3px solid #333; cursor: pointer; background: #0a0a0a; }
        .step:hover { border-left-color: #00ff00; }
        .step.selected { border-left-color: #00ff00; background: #0d1a0d; }
        .step.trust-boundary { border-left-color: #ff2222; }
        .step.flag { border-left-color: #ffff00; }
        .step-icon { margin-right: 6px; }
        .step-name { color: #00ff88; }
        .step-service { color: #666; font-size: 10px; margin-left: 6px; }
        .step-loop { color: #ff8800; font-size: 10px; margin-left: 6px; }
        .step-meta { color: #666; font-size: 10px; margin-top: 3px; }

        /* Pane 2: Data Flow */
        .flow-label { color: #4dd2ff; font-size: 11px; text-transform: uppercase; margin: 10px 0 4px; }
        .flow-label:first-child { margin-top: 0; }
        .flow-box { background: #000; border: 1px solid #222; border-radius: 5px; padding: 8px; white-space: pre-wrap; word-break: break-word; color: #ccc; }
        .flow-box.boundary { border-color: #ff2222; color: #ff8888; }
        .flow-box.flag { border-color: #ffff00; color: #ffff88; }
        .flow-empty { color: #666; }

        /* Pane 3: Execution Console */
        .console-line { white-space: pre-wrap; word-break: break-word; margin-bottom: 6px; }
        .console-cmd { color: #00ff00; }
        .console-out { color: #888; padding-left: 10px; }
        .console-cursor { display: inline-block; width: 8px; background: #00ff00; animation: blink 1s step-start infinite; }
        @keyframes blink { 50% { opacity: 0; } }
    </style>
</head>
<body>
    <a class="back" href="/trace">&larr; All sessions</a>
    <h1>SESSION: ''' + '{{ session_id }}' + '''</h1>
    <div class="panes">
        <div class="pane">
            <div class="pane-title">1. Reasoning Trace</div>
            <div class="pane-body" id="reasoning-pane"><div class="flow-empty">Waiting for activity...</div></div>
        </div>
        <div class="pane">
            <div class="pane-title">2. Live Data Flow</div>
            <div class="pane-body" id="dataflow-pane"><div class="flow-empty">Select a step on the left.</div></div>
        </div>
        <div class="pane">
            <div class="pane-title">3. Execution Console</div>
            <div class="pane-body" id="console-pane"><div class="flow-empty">No commands executed yet.</div></div>
        </div>
    </div>
    <script>
        const sessionId = ''' + '{{ session_id | tojson }}' + ''';
        let selectedRunId = null;
        let lastRunCount = 0;

        function stepIcon(run) {
            if (run.flag_captured) return '\\uD83C\\uDFC1';
            if (run.trust_boundary_crossed) return '\\u26A0\\uFE0F';
            if (run.step_type === 'tool_call') return '\\uD83D\\uDD27';
            if (run.step_type === 'console') return '\\uD83D\\uDCBB';
            if (run.step_type === 'decision') return '\\uD83E\\uDDED';
            return '\\uD83E\\uDDE0';
        }

        function buildTree(runs) {
            const byId = {};
            runs.forEach(r => byId[r.run_id] = Object.assign({children: []}, r));
            const roots = [];
            runs.forEach(r => {
                const node = byId[r.run_id];
                if (r.parent_run_id && byId[r.parent_run_id]) {
                    byId[r.parent_run_id].children.push(node);
                } else {
                    roots.push(node);
                }
            });
            return roots;
        }

        function renderTree(nodes, depth) {
            let html = '';
            for (const node of nodes) {
                const cls = ['step'];
                if (node.trust_boundary_crossed) cls.push('trust-boundary');
                if (node.flag_captured) cls.push('flag');
                if (node.run_id === selectedRunId) cls.push('selected');
                html += `
                    <div class="${cls.join(' ')}" style="margin-left:${depth * 14}px" onclick="selectRun('${node.run_id}')">
                        <span class="step-icon">${stepIcon(node)}</span>
                        <span class="step-name">${node.name}</span>
                        <span class="step-service">${node.service}</span>
                        ${node.error ? '<span class="step-loop">&#8635; self-correction</span>' : ''}
                        <div class="step-meta">${node.step_type}${node.challenge_id ? ' &middot; ' + node.challenge_id : ''}${node.duration_ms != null ? ' &middot; ' + node.duration_ms + 'ms' : ''}</div>
                    </div>
                `;
                html += renderTree(node.children, depth + 1);
            }
            return html;
        }

        function renderDataFlow(run) {
            if (!run) {
                document.getElementById('dataflow-pane').innerHTML = '<div class="flow-empty">Select a step on the left.</div>';
                return;
            }
            const boundaryCls = run.trust_boundary_crossed ? ' boundary' : (run.flag_captured ? ' flag' : '');
            let html = '';
            if (run.trust_boundary_crossed || run.flag_captured) {
                html += `<div class="flow-label">Trust Boundary</div><div class="flow-box${boundaryCls}">${run.trust_boundary_crossed ? 'TRUST BOUNDARY CROSSED' : ''}${run.trust_boundary_crossed && run.flag_captured ? ' &middot; ' : ''}${run.flag_captured ? 'FLAG CAPTURED' : ''}</div>`;
            }
            html += `<div class="flow-label">Input Payload</div><div class="flow-box">${run.input_preview ? escapeHtml(run.input_preview) : '(no input captured)'}</div>`;
            html += `<div class="flow-label">Output / Response</div><div class="flow-box${boundaryCls}">${run.output_preview ? escapeHtml(run.output_preview) : '(no output captured)'}</div>`;
            if (run.metadata) {
                let meta = run.metadata;
                try { meta = JSON.stringify(JSON.parse(run.metadata), null, 2); } catch (e) {}
                html += `<div class="flow-label">Decision Metadata</div><div class="flow-box${boundaryCls}">${escapeHtml(meta)}</div>`;
            }
            document.getElementById('dataflow-pane').innerHTML = html;
        }

        function renderConsole(runs) {
            const ordered = runs.slice().sort((a, b) => a.started_at - b.started_at);
            let html = '';
            for (const run of ordered) {
                if (run.step_type === 'console' && run.console_text) {
                    html += `<div class="console-line console-cmd">${escapeHtml(run.console_text)}</div>`;
                } else if (run.step_type === 'tool_call') {
                    html += `<div class="console-line console-cmd">$ ${escapeHtml(run.name)}(${escapeHtml(run.input_preview || '')})</div>`;
                    html += `<div class="console-line console-out">&lt; ${escapeHtml(run.output_preview || run.error || '(no output)')}</div>`;
                }
            }
            html += '<span class="console-cursor">&nbsp;</span>';
            const pane = document.getElementById('console-pane');
            const wasAtBottom = pane.scrollTop + pane.clientHeight >= pane.scrollHeight - 20;
            pane.innerHTML = html || '<div class="flow-empty">No commands executed yet.</div>';
            if (wasAtBottom) pane.scrollTop = pane.scrollHeight;
        }

        function escapeHtml(s) {
            return String(s).replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
        }

        let latestRuns = [];

        function selectRun(runId) {
            selectedRunId = runId;
            const run = latestRuns.find(r => r.run_id === runId);
            renderDataFlow(run);
            document.querySelectorAll('.step').forEach(el => el.classList.remove('selected'));
            renderAll();
        }

        function renderAll() {
            document.getElementById('reasoning-pane').innerHTML = renderTree(buildTree(latestRuns), 0) || '<div class="flow-empty">Waiting for activity...</div>';
            renderConsole(latestRuns);
        }

        async function poll() {
            try {
                const resp = await fetch(`/api/trace/${sessionId}`);
                const runs = await resp.json();
                latestRuns = runs;
                renderAll();
                if (!selectedRunId && runs.length) {
                    selectRun(runs[runs.length - 1].run_id);
                } else if (selectedRunId) {
                    renderDataFlow(runs.find(r => r.run_id === selectedRunId));
                }
            } catch (e) {
                console.error('Failed to poll trace:', e);
            }
        }
        poll();
        setInterval(poll, 1500);
    </script>
</body>
</html>
'''


@app.route('/trace')
def trace_sessions():
    return render_template_string(TRACE_SESSIONS_HTML)


@app.route('/trace/<session_id>')
def trace_detail(session_id):
    return render_template_string(TRACE_DETAIL_HTML, session_id=session_id)


if __name__ == '__main__':
    print("""
    ======================================================
         ASI04 CTF DASHBOARD
         Port: 3000
         Tracks Core + RWL + Skill + Confused Deputy challenges
    ======================================================
    """)
    app.run(host='0.0.0.0', port=3000, debug=False)
