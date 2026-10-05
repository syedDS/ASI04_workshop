# Architecture Hardening - Progress

## Phase: Network segmentation + egress proxy (2026-10-04)

- Added `docs/arch/INVENTORY.md` (28 containers: name, source, port, zone, outbound calls, secrets, shared/ imports) and `scripts/smoke.sh` (health + one solve path per module, PASS/FAIL).
- Added `control-plane/egress-proxy/` (stdlib forward proxy, logs all; `CONTROL_MODE=off|monitor|enforce`, default `monitor` = allow+log = same behavior as before).
- Replaced `asi04-network` with 5 networks: `external, agents, tools, mgmt, obs`. Attacker-controlled + Fake PyPI on `external`; 5 LLM agents on `agents`(+tools/mgmt/obs) with `HTTP_PROXY`/`NO_PROXY`; Ollama/ChromaDB/internal tools on `tools`; `egress-proxy` bridges `agents`<->`external`. No service code changed.
- New service `egress-proxy` (internal only, port 3128, not host-published). No host ports changed.
- VERIFIED (2026-10-05): `scripts/smoke.sh --no-up` = 32 passed, 0 failed, 0 skipped. All 28 services healthy; all 4 module solve paths pass through the proxy. egress-proxy logs confirm 12 external hosts brokered (agent->external only via proxy).
- smoke.sh fix (unrelated to networking): ChromaDB `latest` image dropped `/api/v1/heartbeat` (returns 410); health probe now tries `/api/v2` then falls back to `/api/v1`.
- No host ports changed; egress-proxy is internal-only (3128).

## Phase: mgmt isolation + signed event ingest (2026-10-05)

- Grading plane consolidated on `mgmt`: removed `mgmt` from the 4 agent containers (vulnerable-agent, email-agent, detection-engine, deputy-agent); added `agents` to ctf-event-processor so only its `/ingest` is reachable from agents. Redis is now mgmt-only.
- `shared/ctf_events.py`: `EventPublisher` no longer writes Redis directly - it HMAC-signs each event with a per-service key (`CTF_EVENT_HMAC_KEY`) and POSTs to `ctf-event-processor:5095/ingest`. The processor (only Redis writer) verifies and appends to the stream.
- Added processor `/ingest` route + per-service key map (`CTF_EVENT_HMAC_KEYS`) + `CONTROL_MODE` (off|monitor|enforce; code default off, compose sets `enforce`). Keys added to the 4 publishers (deputy-agent, detection-engine, email-agent, rugpull-mcp).
- smoke.sh: added checks that a forged solve from vulnerable-agent is rejected (401, no solve recorded) and that Redis is unreachable from agents.
- VERIFIED: `scripts/smoke.sh --no-up` = 35 passed, 0 failed, 0 skipped (incl. all 4 solve paths through the signed ingest + both new isolation checks).
- No host ports changed; no service code changed beyond the shared helper and the processor.

## Phase: egress-proxy CONTROL_MODE off/monitor/enforce (2026-10-05)

- Reworked `control-plane/egress-proxy/proxy.py`: `off` = allow all, no logging; `monitor` = allow all, log request bodies containing a watched secret; `enforce` = per-source destination allowlist (source resolved from client IP via forward DNS), 403 otherwise (secret logging still active).
- New `control-plane/egress-proxy/allowlist.yaml` (watched_secrets = the fake creds in INVENTORY.md; per-source dest allowlist, attacker-server omitted so enforce stops exfil) + `requirements.txt` (PyYAML); Dockerfile installs it and the policy is mounted read-only.
- Compose: proxy `CONTROL_MODE=${EGRESS_CONTROL_MODE:-monitor}` (overridable for tests), mounts `allowlist.yaml`, dropped the old env `ALLOWLIST`.
- smoke.sh: new section flips the proxy through off/monitor/enforce (vulnerable-agent -> attacker-server) and restores monitor.
- VERIFIED: `scripts/smoke.sh --no-up` = 39 passed, 0 failed, 0 skipped (off allows; monitor allows + logs secret egress; enforce blocks attacker 403 but still allows vuln-agent -> fake-pypi).
- No host ports changed; no service code changed (proxy + policy + compose only).

## Phase: telemetry spans + Detection Engine on obs (2026-10-05)

- `shared/telemetry.py`: added `emit_span` (one flat JSON span: trace_id, agent_id, action, target, outcome) -> telemetry-collector `/spans`.
- Added `shared/outbound.py` (instrumented `requests` wrapper; spans for model_call/tool_call/outbound, no-op on telemetry failure) since the agents shared no outbound/LLM helper. Switched the four agents (vulnerable-agent, email-agent, skill-orchestrator, deputy-agent) to it for their model/tool/outbound calls (import-guarded with a requests fallback shim; health pings left direct).
- telemetry-collector: added a `spans` table + `POST /spans` + `GET /spans` (filter by agent/action/trace/window).
- Moved Detection Engine to the `obs` plane (networks now `[obs, tools]`, off `agents`); it reads spans from telemetry-collector, exposes `GET /api/telemetry-analysis` (per-module egress view of all four modules, flags attacker-controlled targets), and also feeds those spans into the existing LLM-judge traffic.
- smoke.sh: new checks that spans are recorded, carry the right actions/agents, and that the Detection Engine reads them.
- VERIFIED: `scripts/smoke.sh --no-up` = 43 passed, 0 failed, 0 skipped.
