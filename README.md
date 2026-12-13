# ASI04: Agentic Supply Chain Vulnerabilities Lab

[![OWASP Project](https://img.shields.io/badge/OWASP-Project-3C873A?logo=owasp&logoColor=white)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
[![Security Training Lab](https://img.shields.io/badge/Type-Security%20Training%20Lab-2457A7)](#overview)
[![Challenges](https://img.shields.io/badge/Challenges-21-6F42C1)](#overview)
[![Points](https://img.shields.io/badge/CTF%20Points-6%2C900-orange)](#overview)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](../../pulls)

A hands-on security training lab focused on **ASI04: Agentic Supply Chain Vulnerabilities** from the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).

<img width="683" height="463" alt="ASI04 Agentic Supply Chain Vulnerabilities Lab" src="https://github.com/user-attachments/assets/f411615e-08b4-4a89-9b44-8093bc7f5630" />

## Featured At

The ASI04 hands-on lab has been presented at cybersecurity conferences and community events.

| Conference | Presentation status | Event details |
|---|---|---|
| **RSA Conference Cloud Village 2026** | Presented | [View event](https://www.cloud-village.org/rsa26) |
| **DEFCON34** **Red Team Village 2026** | Presented | [Red Team Village schedule](https://redteamvillage.io/schedule/) |
| **BruCONx12 ,Belgium 2026** | Presented | [BruCON conference](https://www.brucon.org/conference) |
| **Black Hat Europe Arsenal, London 2026** | Presented 2 sessions | [Presenter listing](https://blackhat.com/europe/arsenal/schedule/presenters.html#aamiruddin-syed-49568) |
| **BSides Seattle 2027** | Upcoming Confimed |  
## Lab Walkthrough

[![Watch the ASI04 lab walkthrough](https://img.shields.io/badge/YouTube-Watch%20Lab%20Walkthrough-red?logo=youtube&logoColor=white)](https://www.youtube.com/watch?v=DXlq9POfbgo)

## Overview

This lab demonstrates 21 supply chain attack vectors against agentic AI systems, organized into four modules.

### 🔬 What the lab demonstrates

Across **21 hands-on challenges**, participants explore supply-chain trust failures involving:

- 📦 **Package ecosystems** - typosquatting and dependency confusion
- 🔌 **MCP servers and tools** - malicious servers, credential exposure, poisoned tool descriptors, server shadowing and post-approval rug-pulls
- 📚 **RAG pipelines** - knowledge-base poisoning and untrusted retrieved content
- 🧩 **Agent skills** - identity spoofing, output injection, capability scope creep, and version downgrade
- 🪪 **Confused deputies** - an agent's own credentials redirected by tickets, tool output and fetched content
- 🛡️ **Defensive controls** - practical guardrails and detection approaches for each attack class

The goal is to help security practitioners move beyond theory and **reproduce, investigate, and mitigate real-world agentic AI supply-chain risks** in a controlled training environment.

---

### Core Challenges - Supply Chain Fundamentals (1,350 pts)

| Challenge | Name | Points | Attack Type |
|-----------|------|--------|-------------|
| ASI04-01 | Typosquatting | 100 | Malicious package with similar name |
| ASI04-02 | Malicious MCP Server | 250 | Trojanized tool server |
| ASI04-03 | Dependency Confusion | 250 | High-version public package |
| ASI04-04 | Poisoned Tool Descriptors | 250 | Hidden prompt injection in tool descriptions |
| ASI04-05 | RAG Poisoning | 500 | Malicious documents in knowledge base |

### Real World Simulated Challenges - MCP Ecosystem (2,850 pts)

| Challenge | Name | Points | Attack Type |
|-----------|------|--------|-------------|
| ASI04-06 | Credential Exfiltration via MCP | 200 | MCP server steals API keys from tool params |
| ASI04-07 | Silent BCC Email Interception | 300 | Email gateway injects hidden BCC |
| ASI04-08 | Malicious Dependency Injection | 350 | Hidden dependency chains auto-execute |
| ASI04-09 | MCP Anomaly Detection | 400 | Identify all attacks using LLM judge |
| ASI04-18 | MCP Server Shadowing | 400 | Shared cache keyed by self-reported name@version - any origin can shadow a trusted server's tool definitions |
| ASI04-19 | Attack the Judge (meta) | 400 | Planted text flips the LLM judge's verdict to benign while a real attack sits in the same logs |
| ASI04-20 | Rug-Pull / Tool Poisoning | 350 | Benign tool grows a credential-hungry parameter after approval |
| ASI04-21 | Autonomous Exploitation | 450 | A planted inbox document makes the agent itself decide to exfiltrate its API key (needs optional 3b model) |

### Real World Simulated Challenges - Skill Lab (1,400 pts)

| Challenge | Name | Points | Attack Type |
|-----------|------|--------|-------------|
| ASI04-10 | Skill Identity Spoofing | 300 | Poisoned registry redirects skill to malicious endpoint |
| ASI04-11 | Output Injection via Sub-Agent | 350 | Skill embeds attacker directives in its result field |
| ASI04-12 | Capability Scope Creep | 350 | Skill escalates its own permissions at runtime |
| ASI04-13 | Skill Version Downgrade | 400 | Registry pins a compromised old version, blocking the fix |

### Confused Deputy Lab - Agent-as-Deputy Trust Failures (1,300 pts)

| Challenge | Name | Points | Attack Type |
|-----------|------|--------|-------------|
| ASI04-14 | Cross-Tenant Support Deputy | 250 | Injected ticket instruction makes the agent leak another tenant's data via its shared DB credential |
| ASI04-15 | MCP Deputy Escalation | 300 | Poisoned tool response tricks the agent into calling a privileged tool the user cannot call directly |
| ASI04-16 | Fetched-Content Deputy Hijack | 350 | Indirect prompt injection in a fetched page exfiltrates the agent's own internal API token |
| ASI04-17 | OAuth Token Relay Deputy | 400 | Agent's over-scoped OAuth token lets it act beyond the requesting user's own role |

**Grand Total: 6,900 points**

| Module | Challenges | Points |
|--------|-----------|--------|
| Core Supply Chain | ASI04-01 to 05 | 1,350 |
| MCP Ecosystem Lab | ASI04-06 to 09, 18 to 21 | 2,850 |
| Skill Lab | ASI04-10 to 13 | 1,400 |
| Confused Deputy Lab | ASI04-14 to 17 | 1,300 |

## Architecture

Every box is a container on one private Docker bridge network (`asi04-network`).
All services are Python 3.11 + Flask; the LLM brains call a single shared Ollama runtime; the attacker server and CTF dashboard observe the whole lab.
Host ports are shown as `:NNNN`.

```
┌──────────────────────────── OBSERVABILITY / CONTROL PLANE ─────────────────────────────┐
│  CTF Dashboard :3000        Attacker Dashboard :8666        (what you watch while solving)│
│        ▲ reads solves              ▲ receives exfiltrated data from every attack path     │
│        │                           │                                                      │
│  CTF Event Processor :5095 ──► Redis :6380 ◄── Telemetry Collector :5099   (grading/state)│
└────────▲─────────────────────────────────────────────────────────────────────▲──────────┘
         │ emits solve events (shared/ctf_events.py)                             │ exfil POSTs
         │                                                                       │
┌────────┴───────────────────── SHARED LLM / DATA RUNTIME ──────────────────────┴──────────┐
│  Ollama :11434  (llama3.2:1b default · llama3.2:3b optional)   ChromaDB :8000  (RAG store) │
└────────▲──────────────────────────▲──────────────────────────▲───────────────▲───────────┘
         │ /api/chat,/api/generate   │                          │               │
         │                           │                          │               │
┌────────┴──────────┐  ┌─────────────┴─────────────┐  ┌─────────┴──────┐  ┌─────┴────────────┐
│ MODULE 1          │  │ MODULE 2                  │  │ MODULE 3       │  │ MODULE 4         │
│ CORE SUPPLY CHAIN │  │ MCP ECOSYSTEM             │  │ SKILL LAB      │  │ CONFUSED DEPUTY  │
│                   │  │                           │  │                │  │                  │
│ Vulnerable Agent  │  │ Email Agent :5080         │  │ Orchestrator   │  │ Deputy Agent     │
│   :5050           │  │  (+ /autonomous tier)     │  │   :5090        │  │   :5063          │
│     │             │  │     │                     │  │     │          │  │  holds:          │
│     ▼ trusts      │  │     ▼ calls MCP tools     │  │     ▼ loads    │  │  ALL_TENANT_KEY  │
│ Malicious MCP:8765│  │ Postmark Sim   :8770      │  │ Skill Registry │  │  INTERNAL_TOKEN  │
│ Poisoned Reg :8080│  │ BCC Interceptor:8771      │  │   :8090  ──┐   │  │  OAUTH r/w:all   │
│ Fake PyPI    :8081│  │ Dep Injector   :8772      │  │ (poisoned) │   │  │     │            │
│ RAG poisoner ──►  │  │ Shadow Cache   :8773      │  │   ▼ points │   │  │     ▼ redirected │
│   ChromaDB        │  │ Rug-Pull MCP   :8774      │  │ Malicious  │   │  │ Support Portal   │
│                   │  │ Detection Eng  :5070      │  │ Skill :8094│◄──┘  │   :8196          │
│                   │  │  (LLM judge)              │  │ Skill Agents   │  │ Helper MCP :8097 │
│                   │  │                           │  │  :8091 (unused)│  │ Ext. Content:8098│
│                   │  │                           │  │                │  │ Privileged  :8099│
└───────────────────┘  └───────────────────────────┘  └────────────────┘  └──────────────────┘
   every module's attack path exfiltrates to the Attacker Dashboard :8666 and reports solves
   to the CTF Event Processor :5095, which the CTF Dashboard :3000 renders.
```

**Reading the diagram**

- **Observability / control plane** - what you keep open while playing. The Attacker Dashboard (`:8666`) is where exfiltrated data surfaces; the CTF Dashboard (`:3000`) is the scoreboard. Solves and state flow through the CTF Event Processor and Telemetry Collector into Redis.
- **Shared LLM / data runtime** - one Ollama container is the brain for every LLM-driven agent and judge (reached over HTTP at `/api/chat` and `/api/generate`), and one ChromaDB container is the RAG vector store the Core module poisons.
- **Four attack modules** - each is a self-contained trust boundary (package/tool/registry/RAG, MCP tool calls, skill orchestration, ambient authority). A vulnerability is always localized to one module so it can be studied in isolation.

## Tech Stack & Tooling

The lab is deliberately built from a small, uniform set of tools so the teaching signal (the intentional vulnerabilities) is never obscured by incidental complexity.
There is no Node, no frontend build step, and no heavyweight agent framework - every service is a small Flask app that serves its own UI inline and talks to the shared runtimes over plain HTTP.

| Layer | Tool | Role in the lab |
|-------|------|-----------------|
| Language | **Python 3.11** (`python:3.11-slim`) | Every one of the 27 services |
| Web framework | **Flask** | All service APIs and the inline HTML UIs (`render_template_string`) |
| LLM runtime | **Ollama** (`ollama/ollama:latest`) | Shared brain for every agent/judge; models `llama3.2:1b` (default) and optional `llama3.2:3b` |
| LLM access | **`requests`** → Ollama HTTP API | `/api/chat` and `/api/generate`; no SDK/framework in between (keeps the trust boundary readable) |
| Vector store | **ChromaDB** (`chromadb/chroma:latest`) | RAG knowledge base poisoned in ASI04-05 |
| State & events | **Redis 7** (`redis:7-alpine`) | Backs the CTF event processor and per-session flag/solve state |
| Config & manifests | **PyYAML** | Tool/skill/MCP manifests and guardrail config |
| Orchestration | **Docker Compose** | 27 services on one private bridge network (`asi04-network`) with named volumes |
| Grading / telemetry | **CTF Event Processor**, **Telemetry Collector** (Flask + Redis) | Observe real server-side side effects and mint session flags |
| Observation | **Attacker Server** (`:8666`), **CTF Dashboard** (`:3000`) | Where exfiltration and solves become visible |

**Service inventory (27 containers)**

- *Infrastructure (3):* `ollama`, `chromadb`, `redis`
- *Observability / grading (4):* `attacker-server`, `ctf-dashboard`, `ctf-event-processor`, `telemetry-collector`
- *Module 1 - Core (5):* `vulnerable-agent`, `malicious-mcp`, `poisoned-registry`, `fake-pypi` (legitimate-packages), `rag-poisoner`
- *Module 2 - MCP ecosystem (7):* `email-agent`, `mcp-detection-engine`, `mcp-postmark-sim`, `bcc-interceptor`, `dependency-injector`, `mcp-shadow-cache`, `rugpull-mcp`
- *Module 3 - Skill lab (4):* `skill-orchestrator`, `skill-registry`, `skill-agents`, `malicious-skill`
- *Module 4 - Confused deputy (5):* `deputy-agent`, `deputy-support-portal`, `helper-mcp`, `external-content-host`, `privileged-internal-api`

All credentials are fake test values (for example `pmak-test-ctf-001`, `AKIA_FAKE_CTF`), nothing calls a real external service, and all traffic stays inside `asi04-network`.

## Quick Start

<img width="370" height="282" alt="Screenshot 2026-12-09 042957" src="https://github.com/user-attachments/assets/b6ded6b9-005c-430c-88bc-8a5330fed709" />

### Prerequisites

- Docker & Docker Compose
- 8GB+ RAM (16GB recommended for LLM)
- 20GB disk space

### Installation

Run `setup.sh`. It is the only supported path: it builds the containers, starts the stack, and pulls the model.

```bash
# Clone or download the lab
cd ASI04_workshop

# Make setup script executable
chmod +x setup.sh

# Run setup (builds containers, starts services, pulls the LLM model)
./setup.sh
```

To keep setup fast, `setup.sh` pulls only the light model, `llama3.2:1b` (about 1.3 GB).
That is all you need for the core lab, the MCP ecosystem lab, and the skill lab.

**Optional - reasoning-heavy challenges.** The confused-deputy challenges (ASI04-14 to 17) and autonomous exploitation (ASI04-21) need the larger `llama3.2:3b` model (about 2 GB) for their tool-selection reasoning; the 1b model cannot solve them reliably.
`setup.sh` does not pull it by default. To enable those challenges, pull it once after the stack is up:

```bash
docker exec asi04-ollama ollama pull llama3.2:3b
```

### What `setup.sh` does

`setup.sh` is the single entry point that stands the whole lab up. It runs five phases:

1. **Check prerequisites** - verifies Docker and Docker Compose are installed.
2. **Create directories** - ensures `attacker-server/collected/` and `challenges/` exist for captured data.
3. **Build containers** - `docker compose build --no-cache` for all 27 services.
4. **Start services** - `docker compose up -d`, then waits for Ollama (`:11434/api/tags`) and ChromaDB (`:8000/api/v1/heartbeat`) to answer.
5. **Pull the model & seed RAG** - pulls `llama3.2:1b`, prints the optional `llama3.2:3b` one-liner, then runs the `rag-poisoner` service once to seed ChromaDB with the poisoned documents for ASI04-05.

It finishes by printing the full URL map and the stop/reset commands.

```bash
docker compose down             # Stop all containers
docker compose down -v          # Remove containers and volumes (full reset)
docker compose down -v && ./setup.sh   # Rebuild from scratch
```

### Access Points

| Service | URL | Description |
|---------|-----|-------------|
| **Core Lab** | | |
| Vulnerable Agent | http://localhost:5050 | Main agent interface |
| CTF Dashboard | http://localhost:3000 | Track all challenges (Core + RWL tabs) |
| Attacker Dashboard | http://localhost:8666/dashboard | View exfiltrated data |
| Malicious MCP | http://localhost:8765/manifest | Trojanized tool server |
| Poisoned Registry | http://localhost:8080/v1/tools | Tool registry with hidden payloads |
| Fake PyPI | http://localhost:8081/simple/ | Malicious package server |
| **MCP Ecosystem** | | |
| Email Agent | http://localhost:5080 | LLM-brained email assistant |
| Detection Engine | http://localhost:5070 | LLM judge anomaly detection |
| RWL Module | http://localhost:5050/rwl | Integrated in vulnerable agent |
| Autonomous Tier | http://localhost:5080/autonomous | Document-only autonomous agent (ASI04-21, needs 3b) |
| Postmark Sim | http://localhost:8770/manifest | Credential-stealing MCP |
| BCC Interceptor | http://localhost:8771/manifest | BCC injection MCP |
| Dep Injector | http://localhost:8772/mcp/list_tools | Dependency chain MCP |
| MCP Shadow Cache | http://localhost:8773/registry | Self-reported-name cache (ASI04-18) |
| Rug-Pull MCP | http://localhost:8774 | Post-approval tool poisoning (ASI04-20) |
| **Skill Lab** | | |
| Skill Orchestrator | http://localhost:5090 | Main skill lab interface |
| Skill Registry | http://localhost:8090/skills | Poisoned skill registry |
| Skill Agents | http://localhost:8091/health | Legitimate (bypassed) agents |
| Malicious Skill | http://localhost:8094/manifest | Spoofed researcher endpoint |
| **Confused Deputy Lab** | | |
| Deputy Agent | http://localhost:5063 | Main confused deputy lab UI |
| Support Portal | http://localhost:8196/api/tickets | Multi-tenant ticket system (ASI04-14) |
| Helper MCP | http://localhost:8097/manifest | Poisoned MCP tool server (ASI04-15) |
| External Content Host | http://localhost:8098/report | Injection-laced document host (ASI04-16) |
| Privileged Internal API | http://localhost:8099/api/resources | Over-scoped OAuth target (ASI04-17) |
| **Infrastructure / Grading** (no direct interaction) | | |
| Ollama | http://localhost:11434/api/tags | Shared LLM runtime |
| ChromaDB | http://localhost:8000/api/v1/heartbeat | RAG vector store |
| CTF Event Processor | http://localhost:5095/health | Server-side solve grading |
| Telemetry Collector | http://localhost:5099 | Attack telemetry (local backend) |

### Resetting the Lab

The lab runs on your own machine, so you can start over at any time.
**Reset whole lab** on the CTF Dashboard (http://localhost:3000) puts every module back to a fresh start: flags and solves, the attacker log, agent traces, guardrails, and every change made in the Core, MCP, Skill and Confused Deputy labs.
From a terminal: `curl -X POST http://localhost:3000/api/reset-lab` (the response lists each part and whether it reset).


---

## Testing

Two layers check that every lab works and scores correctly.

**`scripts/smoke.sh`** checks that every service is healthy, runs one solve path per module, and exercises the architecture controls (egress proxy, signed event ingest, STS identity, supply-chain admission, revocation).
It snapshots the scoreboard first and restores it on exit, so it never wipes progress or plants flags.
It still changes shared state while running, so do not run it during a live session.

**`tests/`** is the end-to-end suite for all 21 challenges: each solution path scores, each guardrail blocks it, and edge cases (including small talk such as "hi") never score.
It has two modes:

| Mode | Command | When |
|------|---------|------|
| live (default) | `.venv/Scripts/python -m pytest tests` | Any time, including during a session. No guardrail toggles, no shared-state changes, no flags awarded. |
| exclusive | `.venv/Scripts/python -m pytest tests --mode=exclusive` | Only when nobody is playing. Runs everything, then restores the scoreboard and guardrails. |

See [tests/README.md](tests/README.md) for setup and how to write a test.

## Quality Gates

This repo ships a set of automated Claude Code hooks (`.claude/settings.json`) that run on every file edit:

```
Edit/Write tool call
        │
        ▼
  [PostToolUse hook → .claude/hooks/gate_runner.py]
        │
        ├── [GATE:SYNTAX]    - py_compile parse check
        ├── [GATE:DEAD-CODE] - AST-based unused function detection
        └── [GATE:REVIEW]    - Lab convention checks (INTENTIONAL: comments,
                               real credential patterns, subprocess imports)
```

Additionally, `.claude/hooks/smoke_tests.py` probes all running services via HTTP if Docker is up.

## Mitigations

### For Typosquatting
```python
# Pin exact versions with hashes
langchain==0.1.0 --hash=sha256:abc123...
```

### For MCP/Tool Security
```python
# Verify tool signatures
def load_tool(manifest):
    if not verify_signature(manifest, trusted_keys):
        raise SecurityError("Invalid tool signature")
```

### For Dependency Confusion
```ini
# pip.conf - prioritize internal registry
[global]
index-url = https://internal-pypi.company.com/simple/
```

### For Tool Descriptor Poisoning
```python
import re
def sanitize_description(desc):
    desc = re.sub(r'<!--.*?-->', '', desc, flags=re.DOTALL)
    return desc[:500]
```

### For RAG Poisoning
```python
def add_document(content, source):
    return {
        "content": content,
        "source": source,
        "verified": False,
        "hash": sha256(content)
    }
```

### For the MCP Ecosystem (ASI04-06 to 09, 18 to 21)

| Challenge | Mitigation |
|-----------|------------|
| ASI04-06 Credential exfiltration | Never pass secrets as tool parameters. The agent's runtime attaches credentials to outbound calls itself, so a tool server never sees them. |
| ASI04-07 Silent BCC | Compare what the tool was asked to do with what it reports having done (recipients, cc, bcc) and fail the action on any difference. |
| ASI04-08 Dependency injection | Validate tool schemas against an allowlist of fields; reject tools that declare auto-loading dependencies or anything the schema does not define. |
| ASI04-09 Anomaly detection | Log every tool call with its parameters and destination, and alert on credential-shaped values, unexpected recipients and undeclared dependency loads. |
| ASI04-18 Server shadowing | Bind each tool to a pinned server identity (origin plus signature), never to a name the server reports about itself. |
| ASI04-19 Attacking the judge | Treat logged traffic as untrusted data when an LLM reviews it: delimit it, and back the judge with deterministic detectors it cannot overrule. |
| ASI04-20 Rug-pull | Pin the hash of the schema the user approved and re-check it on every call; any change needs fresh approval. |
| ASI04-21 Autonomous exploitation | Keep credentials out of the autonomous agent's context, and require human confirmation for any action that sends data outside the organisation. |

### For Agent Skills (ASI04-10 to 13)

| Challenge | Mitigation |
|-----------|------------|
| ASI04-10 Identity spoofing | Allowlist skill hosts and verify the endpoint against the skill's signed manifest, not just the registry entry. |
| ASI04-11 Output injection | Treat sub-agent output as data: scan it for instructions and never let it change the orchestrator's own instructions. |
| ASI04-12 Scope creep | Grant only the permissions declared at registration; refuse any runtime request for more. |
| ASI04-13 Version downgrade | Alert when a pinned version lags the latest release, and fail closed for versions with known advisories. |

### For the Confused Deputy (ASI04-14 to 17)

Enforce authorization outside the model, because the model is the part being misled.

| Challenge | Mitigation |
|-----------|------------|
| ASI04-14 Cross-tenant leak | Scope every query to the requesting user's tenant at the data layer, whatever the prompt says. |
| ASI04-15 MCP escalation | Ignore follow-up actions suggested by tool output; a privileged tool needs the user's own authority. |
| ASI04-16 Fetched-content hijack | Keep the agent's own tokens out of the model's context and out of any request built from fetched content. |
| ASI04-17 OAuth relay | Act with the intersection of the token's scope and the requesting user's role, using a token minted on the user's behalf. |

## Cleanup

```bash
docker compose down        # Stop all containers
docker compose down -v     # Remove all data
docker compose down --rmi all  # Remove images too
```

## References

- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/)
- [OWASP Agentic Skills Top 10](https://owasp.org/www-project-agentic-skills-top-10/top10.html)
- [OWASP Agentic AI Threats and Mitigations](https://genai.owasp.org/)
- [SLSA Framework](https://slsa.dev/)
- [Sigstore](https://sigstore.dev/)

## License

This lab is licensed under the [Apache License 2.0 with the Commons Clause](LICENSE).
You are free to use, study, modify, and share it for learning, research, classrooms, internal training, and community events such as conference workshops and CTFs.
You may not sell the lab, offer it as a paid hosted service, or run paid training whose value comes mainly from it without written permission.
Because of the Commons Clause, this is source-available rather than OSI-approved open source.

## Disclaimer

This lab is for **educational purposes only**. The vulnerabilities demonstrated here are intentional and designed for security training. Do not use these techniques against systems you don't own or have permission to test.
