# Architecture Hardening - Progress

## Phase: Network segmentation + egress proxy (2026-10-04)

- Added `docs/arch/INVENTORY.md` (28 containers: name, source, port, zone, outbound calls, secrets, shared/ imports) and `scripts/smoke.sh` (health + one solve path per module, PASS/FAIL).
- Added `control-plane/egress-proxy/` (stdlib forward proxy, logs all; `CONTROL_MODE=off|monitor|enforce`, default `monitor` = allow+log = same behavior as before).
- Replaced `asi04-network` with 5 networks: `external, agents, tools, mgmt, obs`. Attacker-controlled + Fake PyPI on `external`; 5 LLM agents on `agents`(+tools/mgmt/obs) with `HTTP_PROXY`/`NO_PROXY`; Ollama/ChromaDB/internal tools on `tools`; `egress-proxy` bridges `agents`<->`external`. No service code changed.
- New service `egress-proxy` (internal only, port 3128, not host-published). No host ports changed.
- VERIFIED (2026-10-05): `scripts/smoke.sh --no-up` = 32 passed, 0 failed, 0 skipped. All 28 services healthy; all 4 module solve paths pass through the proxy. egress-proxy logs confirm 12 external hosts brokered (agent->external only via proxy).
- smoke.sh fix (unrelated to networking): ChromaDB `latest` image dropped `/api/v1/heartbeat` (returns 410); health probe now tries `/api/v2` then falls back to `/api/v1`.
- No host ports changed; egress-proxy is internal-only (3128). Backup of pre-change compose at `docker-compose.yml.bak`.
