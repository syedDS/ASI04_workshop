# Infrastructure — AgenticSec-CTF (ASI04 Lab)

As-built reference for the current `docker-compose.yml`. For the design rationale
behind the event-driven grading layer and the phased rollout still ahead, see
the plan this doc summarizes (kept outside git history — ask if you need it
re-derived; the phase table in §5 below is the durable record of it).

## 1. Module map

| Module | Challenges | Core services |
|---|---|---|
| Core Supply Chain | ASI04-01..05 | `vulnerable-agent`, `malicious-mcp`, `poisoned-registry`, `fake-pypi`, `rag-poisoner`, `chromadb` |
| MCP Ecosystem | ASI04-06..09 | `email-agent`, `mcp-postmark-sim`, `bcc-interceptor`, `dependency-injector`, `mcp-detection-engine` |
| Skill Lab | ASI04-10..13 | `skill-orchestrator`, `skill-registry`, `skill-agents`, `malicious-skill` |
| Confused Deputy Lab | ASI04-14..17 | `deputy-agent`, `deputy-support-portal`, `helper-mcp`, `external-content-host`, `privileged-internal-api` |
| Grading (cross-cutting) | — | `ctf-event-processor`, `redis` |
| Platform | — | `ctf-dashboard`, `attacker-server`, `ollama` |

Every module is a separate Docker build context (its own `Dockerfile` +
`requirements.txt`), consistent with `CLAUDE.md`'s modularity rule — a
learner can `docker ps` and see the trust boundary as a container boundary.

## 2. Service inventory (host port → container)

| Service | Host port | Notes |
|---|---|---|
| `ctf-dashboard` | 3000 | Player-facing progress UI |
| `attacker-server` | 8666 | Exfil sink + `/dashboard` (what-an-attacker-sees view) |
| `vulnerable-agent` | 5050 | Core module entry point |
| `malicious-mcp` | 8765 | |
| `poisoned-registry` | 8080 | |
| `fake-pypi` | 8081 | |
| `chromadb` | 8000 | Vector store for RAG poisoning (ASI04-05) |
| `email-agent` | 5080 | MCP Ecosystem entry point |
| `mcp-postmark-sim` | 8770 | |
| `bcc-interceptor` | 8771 | |
| `dependency-injector` | 8772 | |
| `mcp-detection-engine` | 5070 | LLM-judge pattern this lab already had, pre-dating `ctf-event-processor` |
| `skill-orchestrator` | 5090 | Skill Lab entry point |
| `skill-registry` | 8090 | |
| `skill-agents` | 8091 | |
| `malicious-skill` | 8094 | |
| `deputy-agent` | **5063** (container `5060`) | Confused Deputy entry point. Host port intentionally ≠ container port — see §4 |
| `deputy-support-portal` | **8196** (container `8096`) | Same reason |
| `helper-mcp` | 8097 | |
| `external-content-host` | 8098 | |
| `privileged-internal-api` | 8099 | |
| `ctf-event-processor` | 5095 | Detector/grading service, see §3 |
| `redis` | 6380 (container `6379`) | Agent memory (legacy use) **and**, as of this session, the `ctf:events` stream |
| `ollama` | 11434 | Shared local LLM backend — also used as the `llm_judge` detector backend |

## 3. Event-driven grading layer (Confused Deputy Lab only, so far)

Added this session to start decoupling "did they solve it" from the
vulnerable service being exploited. Previously, every challenge's pass/fail
condition was decided inline inside the vulnerable service's own route
handler (e.g. `deputy-agent/app.py` used to set `flag = "ASI04_FLAG{...}"`
directly next to the exploit code it was grading), and `ctf-dashboard`
re-derived "solved" by substring-matching flag strings against
`attacker-server`'s exfil log.

**New flow (Confused Deputy only):**

```
deputy-agent route handler
   │  (unchanged: still returns the flag directly in its own JSON
   │   response and still POSTs to attacker-server, exactly as before —
   │   nothing about the old path was removed)
   │
   └─ shared/ctf_events.py: EventPublisher.publish(challenge_id, session_id, action, payload)
          │
          ▼
      redis stream "ctf:events"  (asi04-redis, now used for this in addition to agent memory)
          │
          ▼
      ctf-event-processor (consumer group "ctf-event-processor", XREADGROUP/XACK)
          │
          ├─ deterministic detectors (ctf-event-processor/detectors/confused_deputy.py)
          │    — named Python predicates, not eval() strings
          │
          ├─ llm_judge detector (ASI04-16 only) — reuses the ask_llm_judge
          │    pattern already proven in mcp-detection-engine, calls Ollama,
          │    requires confidence ≥ 0.8
          │
          ▼
      SQLite (ctf-solves-data volume, /app/data/ctf.db)
          ├─ solves            (session_id, challenge_id) UNIQUE — idempotent
          └─ judge_audit       every llm_judge call, including near-misses
```

**Config-driven, not code-driven:** `ctf-event-processor/detectors/confused-deputy.yaml`
maps `(module, action, challenge_id)` → detector type + flag + points, mounted
read-only so it can be edited without a rebuild.

**Endpoints (`ctf-event-processor`, port 5095):**

| Endpoint | Purpose |
|---|---|
| `GET /health` | detector count, liveness |
| `GET /api/solves?session_id=` | solved-challenge list — not yet consumed by `ctf-dashboard` |
| `GET /admin/events?challenge_id=&session_id=` | raw published events, newest first (facilitator debugging) |
| `GET /admin/judge-audit?challenge_id=` | every LLM-judge verdict, including sub-threshold near-misses |
| `GET /admin/stream-health` | `XLEN` + `XPENDING` summary for the consumer group |

**Status: additive only.** `ctf-dashboard`'s existing substring-match scoring
against `attacker-server` is still the sole source of truth for the visible
scoreboard. `ctf-event-processor` runs side by side and has been verified
live (event publish → detector match → solve recorded; idempotent replay;
crash mid-processing → consumer-group reclaim via `XREADGROUP id="0"` on
restart — this reclaim-on-restart step was found missing and fixed during
live testing, not just assumed working).

## 4. Why `deputy-agent` and `deputy-support-portal` use non-standard host ports

Discovered live: Firefox (and Chromium-based browsers) refuse to navigate to
port `5060` at all — "This address is restricted" — because `5060` is
reserved for SIP and is hardcoded into the browser's hardcoded blocked-port
list. This has nothing to do with Docker or this lab's code; it's a browser
security feature. `8096` was also observed blocked in the same environment.

Fix: only the **host-side** mapping changed (`"5063:5060"`, `"8196:8096"`).
Container-internal ports and all inter-service Docker-DNS URLs
(`SUPPORT_PORTAL_URL=http://deputy-support-portal:8096`, etc.) are untouched
— those are server-to-server calls, never routed through a browser, so they
were never affected by the restricted-port list.

If any other module's UI ever needs direct browser access, check its host
port against the browser's banned-port list before wiring it up (common
offenders: 25, 110, 143, 389, 465, 587, 993, 995, 2049, 5060, 5061, 6000,
6665–6669).

## 5. Migration roadmap (event-driven grading, beyond Confused Deputy)

| Phase | Change | Status |
|---|---|---|
| 1 | `ctf-event-processor` + `shared/ctf_events.py`, wired into `deputy-agent` only | **Done, verified live this session** |
| 2 | `asi03-aws-identity-lab` (referenced in `CLAUDE.md`, not yet built) ships with a `detectors.yaml` from day one | Not started — module doesn't exist yet |
| 3 | Backport event publishing to `vulnerable-agent` (ASI04-01..05); `detectors/core.yaml` | Not started |
| 4 | Same backport for `mcp-ecosystem-lab` (ASI04-06..09) and `skill-lab` (ASI04-10..13) | Not started |
| 5 | Cutover: `ctf-dashboard` reads `ctf-event-processor` as sole source of truth; delete the old substring-match block | Not started — gated on phases 3–4 running live at least once |
| 6 (optional) | `darklab` portal for editable attack-surface content | Not started |

Explicitly **not** planned: consolidating the 5 Confused Deputy containers
into one app. `CLAUDE.md`'s modularity rule already gets more mileage from
container-per-vulnerability than from internal Python module boundaries
would — a learner can see the trust boundary as a process boundary.

## 6. UI/UX — Module Hub (delivered) + roadmap

The player-facing UI was a flat tab bar (Core / RWL1 / RWL2 / Deputy) with no
sense of progression or narrative. A full redesign was scoped (module hub →
per-challenge workspace with Learn/Attack/Validate → live attack trace →
separate facilitator view → progressive hints) but is too large to build in
one pass without risking a half-working rewrite. Scope split:

**Delivered this session:**

- **Module Hub** (`ctf-dashboard/app.py`) — the landing page now leads with
  an overall progress bar and one card per module (Core / MCP Ecosystem /
  Skill Lab / Confused Deputy), each showing its own solved-count, points,
  and progress bar, and driving straight into that module's existing tab.
  Metadata (`MODULES` / `HUB_MODULES`) is derived from the existing
  `CHALLENGES` / `RWL_CHALLENGES` / `SKILL_CHALLENGES` / `DEPUTY_CHALLENGES`
  dicts at request time — points/challenge-ids are never hardcoded a second
  time, which is exactly the drift bug `attacker-server`'s old `/api/flags`
  had (see the event-driven-grading section above).
- **Consistent challenge cards** — every challenge now carries a `story`
  (a short narrative hook explaining *why* the exploit matters, not just
  what to do) and a `difficulty` rating (1–3, rendered as dots), in addition
  to the existing name/points/description/hints/flag.
- **Skill Lab got its own visual identity** (cyan) — it previously shared
  MCP Ecosystem's orange styling under the same `rwl-challenge` CSS class,
  which made the module boundary invisible in the UI even though it's a
  separate module everywhere else (containers, challenge IDs, docs).
- **Attacker-server's `/dashboard` now reads as an attack trace, not a raw
  JSON dump** (`attacker-server/app.py`) — every collected event is mapped
  through `_narrate()` to a headline + icon + severity badge (CRITICAL /
  INFO / NEUTRAL), with the raw JSON payload moved into a collapsed
  `<details>` block instead of being the primary thing on screen. This is
  presentation-only against the *existing* `exfil_log` data — no new
  backend wiring, no dependency on `ctf-event-processor`.

**Deferred — next-phase roadmap (not built yet):**

| Item | What it would take |
|---|---|
| Per-module Challenge Workspace (Learn → Attack → Validate lifecycle per challenge, own route/page) | New Flask routes + templates per module; a per-challenge state model (which stage the player is on) that doesn't exist yet |
| Live Attack Trace wired to real event data, for every module | Requires every module to publish to `ctf-event-processor` first (roadmap §5, phases 3–4) — Confused Deputy is the only module with an event feed today; other modules would need this backed by their own event history, or default to the static story text |
| Player vs. Facilitator UI split | A genuinely separate view/route (e.g. a `facilitator.py` or `/facilitator` blueprint) surfacing `ctf-event-processor`'s `/admin/*` endpoints (event history, judge audit, stream health) plus per-participant/session progress — meaningful once `session_id` is more than a constant (see §1 context on the current single-instance-per-participant deployment model) |
| Progressive hint disclosure (click-to-unlock, optionally point-deducting) | Hints currently render fully expanded; unlocking requires client state (or server-tracked state) per player per hint, plus a product decision on point deduction — the user's stated preference is to **track hint usage, not penalize it**, for a training-focused workshop |

None of the deferred items are blocked by anything shipped this session —
the Module Hub's `MODULES`/`HUB_MODULES` structure and the `story`/
`difficulty` fields on each challenge are meant to be the foundation the
Challenge Workspace is built on top of, not a dead end.
