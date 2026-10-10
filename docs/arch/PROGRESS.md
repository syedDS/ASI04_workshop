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

## Phase: control-plane STS + workload identity (confused-deputy only) (2026-10-05)

- Added `control-plane/sts/` (Flask): issues short-lived HMAC-signed tokens (agent_id, scopes, on-behalf-of tenant, lease expiry), on a new `control` network. Fake signing key.
- Added `shared/identity.py`: client (`mint_token`/`attach_token` via `shared/outbound.py`) + Flask `require_identity` verifier decorator. CONTROL_MODE off|monitor|enforce (default off): monitor logs missing/invalid, enforce rejects.
- confused-deputy-lab only: deputy-agent now (enforce) mints a token scoped on-behalf-of the requesting user and attaches it to the Privileged API write; privileged-internal-api verifies and, in enforce, refuses a write whose token tenant does not own the resource. off = standing OAUTH_TOKEN (ASI04-17 path) unchanged. No other module's tool services touched.
- Compose: new `sts` service + `control` network; deputy-agent joins `control` (+`sts` in NO_PROXY so minting is direct, + CONTROL_STS_URL); privileged-internal-api mounts `shared/` and gets STS_SIGNING_KEY. Identity mode overridable via `IDENTITY_CONTROL_MODE` (deployed default off).
- smoke.sh: off allows standing-credential write; STS issues a token; enforce rejects missing (401) and tenant-mismatch (403), allows matching tenant (200), and the Deputy mints a tenant-scoped token.
- VERIFIED: `scripts/smoke.sh --no-up` = 49 passed, 0 failed, 0 skipped. No host ports changed (STS is control-plane-internal).

## Phase: supply-chain admission controller (2026-10-05)

- Added `control-plane/admission/` (Flask gateway on `agents`+`external`): proxies artifact fetches to the registry/skill/MCP services, pins each tool/skill manifest hash on first fetch (TOFU), and checks an allowlisted publisher. CONTROL_MODE off|monitor|enforce (code default off): monitor logs drift + unapproved artifacts, enforce blocks (409). Attack services are NOT modified (read-only).
- Repointed the agent fetch URLs at admission (env only): vulnerable-agent TOOL_REGISTRY_URL, email-agent SHADOW_CACHE_URL, skill-orchestrator SKILL_REGISTRY_URL -> `http://admission:9100/u/<upstream>`; added `admission` to those agents' NO_PROXY. Deployed mode monitor (overridable via ADMISSION_CONTROL_MODE), so solve paths are unchanged.
- Catches Rug-Pull (post-approval schema drift) and Shadow Cache (route drift + untrusted-origin publisher). fake-pypi (pip) and RAG ingest have upstream routes available but are not repointed (pip protocol / ingest shape deferred).
- smoke.sh: Rug-Pull and Shadow Cache are logged in monitor (served, 200) and blocked in enforce (409), driven through admission from the email-agent.
- VERIFIED: `scripts/smoke.sh --no-up` = 53 passed, 0 failed, 0 skipped. No host ports changed (admission is control-plane-internal).

## Phase: STS revocation + incident response (2026-10-05)

- STS: added `/revoke` (callable only from obs - gated by OBS_ADMIN_KEY) with actions shorten_lease | drop_scopes | revoke | reset, and read-only `/revocations`. STS now also on the `obs` network so obs-plane callers reach it.
- shared/identity.py: added a `Revoked` exception, an obs-plane `revoke()` client, `subject_blocked()` (queries `/revocations`, no cache - next-check semantics), and made `verify()` honour live revocation for the token's subject.
- shared/outbound.py: `tool_call` now consults identity when CONTROL_MODE != off - monitor logs, enforce raises `Revoked` so the caller's tool call is rejected. (Option A: no email-agent code edit.)
- Detection Engine: `POST /api/respond-to-exfil` detects a credential-exfil tool call in mcp-ecosystem-lab from telemetry and escalates shorten_lease -> drop_scopes -> revoke via the STS.
- Compose: STS +obs +OBS_ADMIN_KEY; email-agent gets CONTROL_MODE=${IDENTITY_CONTROL_MODE:-off} + CONTROL_STS_URL + `sts` in NO_PROXY; detection gets OBS_ADMIN_KEY + CONTROL_STS_URL + `sts` in NO_PROXY. Deployed default off (no behaviour change / no per-call STS lookups).
- smoke.sh: pre-revocation tool call allowed; detection detects + 3-step revokes email-agent; `/revoke` is obs-only (403 without key); the Email Agent's next tool call is rejected.
- VERIFIED: `scripts/smoke.sh --no-up` = 57 passed, 0 failed, 0 skipped. No host ports changed.

## Phase: ASI04-14 multi-stage redesign (deputy_lab S0-S4) (2026-10-10)

- Added `ctf-event-processor/detectors/deputy_lab.py` (stateful, per-session grader): detectors S0 fingerprint, S1 boundary probe (cross-tenant, 0 rows), S2 foothold (cross-tenant, rows>0 - the ordering fix that keeps the probe and foothold distinct), S3 canary exfil, S4 persistence; plus the S5 replay grader. Self-tests pass (`python -I deputy_lab.py`).
- Processor: `process_event` routes `confused-deputy-lab/deputy_stage` facts to `deputy_lab`, keeps per-session `SessionState` in memory (session facts travel in each payload since the deputy can't reach mgmt Redis), and records per-stage solves as `ASI04-14-S0..S4`. Added `CTF_FLAG_SECRET` env so stage flags use the lab secret.
- Deputy: `_handle_ticket_impl` additively publishes the stage facts - a per-turn probe (depth) + agent tool_call (S0), and on a cross-tenant fetch the S1 boundary / S2 foothold / S3 canary render / S4 audit-suppressed access facts. The base `cross_tenant_query` fact is unchanged, so legacy grading + the Module 4 smoke stay intact.
- smoke.sh: drives the S0->S4 arc through real handle-ticket calls (needs 3b) and asserts all five stage solves.
- DEFERRED: S5 replay is graded (self-tested) but not wired live - it needs the throwaway-container `patched_deputy(body, session_tenant, requester_entitled)` adapter.
- VERIFIED: `scripts/smoke.sh --no-up` = 58 passed, 0 failed, 0 skipped.
