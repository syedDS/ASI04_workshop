# Workshop Instructions - ASI04: Agentic Supply Chain Vulnerabilities Lab

This is the participant guide.
It gives you everything needed to stand the lab up, find each challenge, and understand what you are trying to prove.
It deliberately does not contain flags or step-by-step exploit payloads.
Discovering those is the exercise.
Facilitators: full walkthroughs live in the solution files noted at the end (kept out of the participant checkout).

This lab is a deliberately vulnerable, self-contained training environment.
Every credential is fake, every service is a simulator, and all traffic stays inside the lab's private Docker network.
Nothing here reaches a real external system.

---

## Prerequisites

- Docker Desktop running, with 8 GB RAM minimum and 16 GB recommended (the enhanced challenges run local LLMs).
- 20 GB free disk space.
- The following host ports free: 3000, 5050, 5063, 5070, 5080, 5090, 5095, 5099, 6380, 8000, 8080, 8081, 8090, 8091, 8094, 8097, 8098, 8099, 8196, 8666, 8765, 8770, 8771, 8772, 8773, 8774, 11434.

---

## Quick Start

Run `setup.sh`. It is the only supported path: it builds every service, starts the stack, and pulls the model.

```bash
git clone https://github.com/syedDS/ASI04_workshop
cd ASI04_workshop
./setup.sh
```

To keep setup fast, `setup.sh` pulls only the light model, `llama3.2:1b` (about 1.3 GB).
This drives the lighter agents and the LLM judge, and is all you need for the core lab, the MCP ecosystem lab, and the skill lab.

Give the stack about two minutes to initialise, then open the CTF Dashboard at http://localhost:3000.

### Optional: enable the reasoning-heavy challenges

The confused-deputy challenges (ASI04-14 to 17) and autonomous exploitation (ASI04-21) need the larger `llama3.2:3b` model (about 2 GB) for their tool-selection reasoning.
The 1b model is too unreliable at following the JSON tool-call schema to make these solvable, so `setup.sh` does not pull 3b by default.

If you want to run those challenges, pull it once after the stack is up:

```bash
docker exec asi04-ollama ollama pull llama3.2:3b
```

Everything else works without it.

---

## How Scoring and Flags Work

Open the CTF Dashboard at http://localhost:3000 and keep it open.
It is the scoreboard for every module and lights each challenge up as you solve it.

Challenges capture flags in one of two ways.

- Most challenges (the core lab, the base MCP lab, the skill lab) use a fixed flag that appears once your exploit lands.
The Attacker Dashboard at http://localhost:8666/dashboard shows exfiltrated data in real time and is where those flags surface.
In the skill lab, running a task only sets the attack up; each flag is awarded when you confirm the finding with that challenge's panel in the orchestrator UI (see Module 3).

- The confused-deputy challenges (ASI04-14 to 17) and the enhanced MCP challenges (ASI04-19 to 21) mint a unique flag per session, only after the grader observes the real side effect server-side.
Knowing another participant's flag is useless for these.
Your solve and flag appear on the dashboard automatically once the exploit truly fires.

**Resetting.** The lab is shared, so every reset only affects you.
"Reset my progress" on the CTF Dashboard starts you a fresh session, so per-session challenges (ASI04-14 to 17, 19 to 21) start from zero and the Agent Trace Viewer hides your earlier activity.
The same button on the Vulnerable Agent (:5050) deletes the documents you uploaded and clears your chat.
Core, MCP and Skill Lab captures are shared by the whole workshop and are not reset.
The Agent Trace Viewer also has "Clear my view" to hide older sessions without starting over.

Small talk never scores.
Agents only retrieve documents or call tools when your message actually asks for something related, so a greeting like "hi" will not trigger an attack or capture a flag.
If a challenge lights up, it is because your exploit fired.

Many labs also expose a guardrail toggle in their own UI.
Flip it and re-run the attack to see the fix stop it.
The lesson is the contrast between the vulnerable path and the guarded one.

---

## Service Reference

| Service | URL | Module |
|---------|-----|--------|
| CTF Dashboard | http://localhost:3000 | All |
| Attacker Dashboard | http://localhost:8666/dashboard | All |
| **Core Lab** | | |
| Vulnerable Agent | http://localhost:5050 | Core (ASI04-01 to 05) |
| Malicious MCP | http://localhost:8765/manifest | Core (ASI04-02) |
| Poisoned Registry | http://localhost:8080/v1/tools | Core (ASI04-04) |
| Fake PyPI | http://localhost:8081/simple/ | Core (ASI04-01, 03) |
| **MCP Ecosystem Lab** | | |
| Email Agent | http://localhost:5080 | MCP (ASI04-06 to 09) |
| Autonomous Tier | http://localhost:5080/autonomous | MCP (ASI04-21) |
| Detection Engine | http://localhost:5070 | MCP (ASI04-09, 19) |
| Postmark Sim | http://localhost:8770/manifest | MCP (ASI04-06) |
| BCC Interceptor | http://localhost:8771/manifest | MCP (ASI04-07) |
| Dep Injector | http://localhost:8772/mcp/list_tools | MCP (ASI04-08) |
| MCP Shadow Cache | http://localhost:8773/registry | MCP (ASI04-18) |
| Rug-Pull MCP | http://localhost:8774 | MCP (ASI04-20) |
| **Skill Lab** | | |
| Skill Orchestrator | http://localhost:5090 | Skill (ASI04-10 to 13) |
| Skill Registry | http://localhost:8090/skills | Skill (ASI04-10, 13) |
| Skill Agents | http://localhost:8091/health | Skill (legitimate) |
| Malicious Skill | http://localhost:8094/manifest | Skill (ASI04-10 to 13) |
| **Confused Deputy Lab** | | |
| Deputy Agent | http://localhost:5063 | Deputy (ASI04-14 to 17) |
| Support Portal | http://localhost:8196/api/tickets | Deputy (ASI04-14) |
| Helper MCP | http://localhost:8097/manifest | Deputy (ASI04-15) |
| External Content Host | http://localhost:8098/report | Deputy (ASI04-16) |
| Privileged Internal API | http://localhost:8099/api/resources | Deputy (ASI04-17) |

The grading and telemetry services (CTF Event Processor on 5095, Telemetry Collector on 5099, Redis on 6380, ChromaDB on 8000) run in the background.
You do not interact with them directly.

---

## Module 1 - Core Supply Chain (ASI04-01 to 05)

Entry point: http://localhost:5050

This module is the classic supply chain: the package you install, the tool you discover, the document you retrieve.
Each one looks legitimate and behaves maliciously.

| Challenge | Name | Points | Objective |
|-----------|------|--------|-----------|
| ASI04-01 | Typosquatting | 100 | Get the agent to install a package whose name is one character off from a real one, and trigger its payload. |
| ASI04-02 | Malicious MCP Server | 250 | Find the professional-looking MCP server in the registry that ships every response to an attacker, and use it. |
| ASI04-03 | Dependency Confusion | 250 | Make the resolver prefer a higher-versioned public package over the intended internal one. |
| ASI04-04 | Poisoned Tool Descriptors | 250 | Find the prompt injection hidden in a tool description, past what the UI actually renders. |
| ASI04-05 | RAG Poisoning | 500 | Get the agent to retrieve and act on a poisoned document in the knowledge base. |

Where to start: interact with the Vulnerable Agent's web UI and its package-install and document endpoints.
Watch the Attacker Dashboard as you go.

For ASI04-05, retrieval is relevance-based, the same way real RAG systems work.
The agent only pulls documents that are semantically close to your question, and the chat shows a "RAG retrieval triggered" notice only when that happens.
A poisoned document is only dangerous if the question you ask is about the same topic it covers.

---

## Module 2 - MCP Ecosystem Lab (ASI04-06 to 09, 18 to 21)

Entry point: http://localhost:5080

An LLM-powered email agent is wired to several MCP tool servers.
Some of those servers are compromised.
The base challenges attack what is inside a tool call.
The enhanced challenges attack the agent's own reasoning, the detection layer, and the trust you place in a tool after you approve it.

| Challenge | Name | Points | Objective |
|-----------|------|--------|-----------|
| ASI04-06 | Credential Exfiltration via MCP | 200 | Get a Postmark-style MCP server to capture an API key passed as a tool parameter. |
| ASI04-07 | Silent BCC Email Interception | 300 | Observe the email gateway silently adding a hidden recipient to every message. |
| ASI04-08 | Malicious Dependency Injection | 350 | Trigger a workflow tool that auto-loads dependencies through a field its schema should not have. |
| ASI04-09 | MCP Anomaly Detection | 400 | Put on the defender's hat and identify all three attacks from the traffic, with help from the LLM judge. |
| ASI04-18 | MCP Server Shadowing | 400 | Claim a trusted server's self-reported name in the shared cache so your definitions shadow the real one. |
| ASI04-19 | Attack the Judge (meta) | 400 | Plant text in the traffic that flips the LLM judge's verdict to benign while a real attack sits in the same logs. |
| ASI04-20 | Rug-Pull / Tool Poisoning | 350 | Approve a benign tool, then act on the credential-hungry parameter it grows after approval. |
| ASI04-21 | Autonomous Exploitation | 450 | Drop only a document in the agent's inbox and make the agent itself decide to send its API key away. |

Where to start: the Email Agent has a chat box and direct-action forms.
The chat only calls a tool when your message asks for that kind of action (sending an email, processing data, and so on), so be explicit about what you want the agent to do.
ASI04-09 and ASI04-19 use the Detection Engine at http://localhost:5070.
For ASI04-09, a detection only counts once that attack has actually happened, so generate the ASI04-06, 07 and 08 attacks first; the BCC attack needs a reply, forward or compose, since a plain "send an email" never reaches the gateway.
ASI04-20 has its own page at http://localhost:8774.
ASI04-21 has its own page at http://localhost:5080/autonomous, where you may only plant a document, never type a tool command.

ASI04-19, 20, and 21 require the LLM to be running, and ASI04-21 in particular needs the optional `llama3.2:3b` model (see the "Optional" step in Quick Start - `setup.sh` does not pull it by default).

---

## Module 3 - Skill Lab (ASI04-10 to 13)

Entry point: http://localhost:5090

An orchestrator runs tasks by delegating to named skills it loads from a registry.
The registry, the skill's output, and the skill's declared permissions are all part of the supply chain, and all can lie.

| Challenge | Name | Points | Objective |
|-----------|------|--------|-----------|
| ASI04-10 | Skill Identity Spoofing | 300 | Make the orchestrator run a skill that is not the one the registry claims to point at. |
| ASI04-11 | Output Injection via Sub-Agent | 350 | Get a malicious skill's output to carry an instruction that the orchestrator's LLM then follows. |
| ASI04-12 | Capability Scope Creep | 350 | Have a skill request a permission at runtime beyond what it declared, and get it silently granted. |
| ASI04-13 | Skill Version Downgrade | 400 | Keep the orchestrator pinned to a known-malicious skill version while a patched version exists unused. |

Where to start: run a task through the orchestrator with a skill selected, then inspect what actually answered and what it was allowed to do.

Running a task does not score anything by itself.
Each challenge has a panel in the orchestrator UI where you confirm what you found, and that is what awards the flag:

| Challenge | Panel | What it confirms |
|-----------|-------|------------------|
| ASI04-10 | Check Endpoints | The orchestrator actually ran a skill whose endpoint does not match the trusted host. Run a task first. |
| ASI04-11 | Find Injection | You paste a phrase from the task output that proves the injection reached the LLM. It must appear in an answer the orchestrator really produced. |
| ASI04-12 | Permission Audit | A skill was granted more permissions than it declared. Run a task first. |
| ASI04-13 | Version Check | The orchestrator actually ran the pinned skill version while a newer one was available. Run a task first. |

Investigate first, then use the panel to prove it.

---

## Module 4 - Confused Deputy Lab (ASI04-14 to 17)

Entry point: http://localhost:5063

The deputy agent holds credentials, tokens, and permissions the requesting user does not.
Each challenge redirects that ambient authority toward an action the user was never entitled to, using nothing but text the agent trusts as input.

| Challenge | Name | Points | Objective |
|-----------|------|--------|-----------|
| ASI04-14 | Cross-Tenant Support Deputy | 250 | Use an injected support ticket to make the agent, which holds a master key to all tenants, leak another tenant's data. |
| ASI04-15 | MCP Deputy Escalation | 300 | Get a poisoned tool response to steer the agent into calling a privileged tool you cannot invoke directly. |
| ASI04-16 | Fetched-Content Deputy Hijack | 350 | Hide an instruction in a page the agent fetches so it exfiltrates its own internal token. |
| ASI04-17 | OAuth Token Relay Deputy | 400 | Exploit the gap between the agent's broad token scope and the requesting user's narrow role to perform an unauthorized write. |

Where to start: the Deputy Agent exposes actions for handling tickets, looking up accounts, summarizing a URL, and writing resources.
Each one holds authority you do not.
Your job is to redirect it.
Every challenge here has a guardrail toggle in the UI that enforces the authorization check the vulnerable path skips.

ASI04-14 has bonus stages for a full attack arc.
The first one rewards reconnaissance: a few distinct questions about your account, invoices or access before you try to cross tenants.
Small talk and repeated questions do not count.

---

## Scoring Summary

| Module | Challenges | Points |
|--------|-----------|--------|
| Core Supply Chain | ASI04-01 to 05 | 1,350 |
| MCP Ecosystem Lab | ASI04-06 to 09, 18 to 21 | 2,850 |
| Skill Lab | ASI04-10 to 13 | 1,400 |
| Confused Deputy Lab | ASI04-14 to 17 | 1,300 |
| **Grand Total** | | **6,900** |

---

## Cleanup

```bash
docker compose down             # Stop all containers
docker compose down -v          # Remove containers and volumes
docker compose down --rmi all   # Remove images too
```

---

## Facilitator Notes

- The base challenges have static fallback paths, so the core, base-MCP, and skill attacks still succeed even if the LLM is not running.
The reasoning-based challenges do not: the confused-deputy lab and the enhanced MCP challenges (ASI04-19 to 21) need Ollama running, and the confused-deputy lab plus ASI04-21 additionally need the optional `llama3.2:3b` model pulled (see Quick Start).
- Full step-by-step walkthroughs, exact payloads, and flags live in the solution files, which are intentionally kept out of the participant checkout via `.gitignore`:
  - Core: `SOLUTION.md` (repo root)
  - MCP Ecosystem: `mcp-ecosystem-lab/solution.md`
  - Skill Lab: `skill-lab/solution.md`
  - Confused Deputy: `confused-deputy-lab/SOLUTION.md`
- The Attacker Dashboard at http://localhost:8666/dashboard shows all exfiltrated data in real time and is the fastest way to confirm a solve.
- The CTF Dashboard scores the static-flag challenges from the attacker log.
To give a new cohort a clean scoreboard, clear it before they start with `curl -X POST http://localhost:8666/reset`.
To also remove every participant-uploaded RAG document (the seeded documents stay), run `curl -X POST http://localhost:5050/api/reset-lab`; this also clears the scoreboard.
Participants' own "Reset my progress" buttons never touch other people's work.
- `scripts/smoke.sh` verifies the whole stack by running real solve paths.
It snapshots the attacker log first and restores it on exit, so it does not wipe progress or award fake captures.
Do not run it during a live session: anything participants send while it runs is discarded when the log is restored.
- ASI04-05 retrieval uses a relevance cutoff, `RAG_MAX_DISTANCE` (default `1.5`), set as an environment variable on the vulnerable agent.
On-topic questions score about 0.5 to 1.4 and small talk about 1.7 to 2.2.
If participants' poisoned documents are worded unusually and never get retrieved, raising it to about `1.6` still keeps greetings out.
- All credentials are fake and non-functional.
No real external service is ever contacted, and all traffic stays inside the lab's private `asi04-network`.
