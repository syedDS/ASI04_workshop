# ASI04 End-to-End Test Suite

Tests every lab (ASI04-01 to 21) against the running Docker stack, over HTTP, the same way a participant does.
For each challenge they check three things: the real solution path scores, the guardrail blocks it, and edge cases (including small talk such as "hi") never score.

## Setup (once)

```bash
py -3.11 -m venv .venv
.venv/Scripts/python -m pip install -r tests/requirements.txt   # Windows
# .venv/bin/python -m pip install -r tests/requirements.txt     # macOS / Linux
```

The stack must be up (`./setup.sh`).
Tests that need `llama3.2:3b` are skipped automatically when it is not pulled.

## Two modes

| Mode | Command | When |
|------|---------|------|
| live (default) | `.venv/Scripts/python -m pytest tests` | Any time, including while participants are playing. |
| exclusive | `.venv/Scripts/python -m pytest tests --mode=exclusive` | Only when nobody is playing. |

**live** runs only tests marked `live`.
They never toggle a guardrail, never change shared lab state, and never write a flag to the scoreboard, so participants are unaffected.
They cover service health, every false-trigger and small-talk case, and the per-session challenges that leave no shared state behind.

**exclusive** runs everything, including every solution path and every guardrail.
Before the run it snapshots the scoreboard (`attacker-server/collected/`) and every guardrail setting, and restores both afterwards, so the run leaves no trace on scores.
Modules with in-memory state that a later participant could inherit restore or restart their own services at the end.
Anything participants do during an exclusive run is lost when the scoreboard is restored.

While writing tests, add `--no-restore` to keep the run's entries for debugging.

## How tests stay isolated

- Every id a test creates starts with `selftest-` (sessions, markers), so test traffic is recognisable in logs and the trace viewer.
- Tests read only attacker-log entries that arrived after their own cursor, and usually only entries carrying their own marker, so concurrent traffic cannot make them pass or fail.
- Per-session challenges use a fresh session id per test and assert exact challenge ids.

## Writing a test

- Give every test exactly one of `@pytest.mark.live` or `@pytest.mark.exclusive`; the run refuses to start otherwise.
- Add `@pytest.mark.llm` (needs `llama3.2:1b`) or `@pytest.mark.llm3b` (needs `llama3.2:3b`) when the test waits on the model.
- Use the helpers in `lab.py` (`lab.post_json`, `lab.attacker.flags_since`, `lab.wait_for_solve`, `lab.guardrail`) and the fixtures in `conftest.py` (`marker`, `session_id`, `cursor`).

## Files

| File | Covers |
|------|--------|
| `test_scoring.py` | Scoreboard: attacker log, dashboard progress |
| `test_core.py` | ASI04-01 to 05 |
| `test_mcp.py` | ASI04-06 to 09, 18 to 21 |
| `test_skill.py` | ASI04-10 to 13 |
| `test_deputy.py` | ASI04-14 to 17 |
