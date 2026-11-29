"""Suite-wide options and fixtures for the ASI04 end-to-end tests.

Two modes:

  --mode=live       (default) Only tests marked `live`. Safe while participants
                    are playing: no guardrail toggles, no shared-state changes,
                    no static flags written to the scoreboard.
  --mode=exclusive  Everything, including full solution paths and guardrails.
                    Run only when nobody is playing. The attacker log (the
                    static-flag scoreboard) and every guardrail are snapshotted
                    first and restored at the end, so the run leaves no trace on
                    scores. Pass --no-restore while developing tests to keep the
                    entries for debugging.

Every test must carry exactly one of the `live` / `exclusive` markers.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

import lab

REPO_ROOT = Path(__file__).resolve().parent.parent
ATTACKER_LOG_DIR = REPO_ROOT / "attacker-server" / "collected"
ATTACKER_CONTAINER = "asi04-attacker"


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--mode", choices=["live", "exclusive"], default="live",
                     help="live: safe during play (default). exclusive: full suite, nobody playing.")
    parser.addoption("--no-restore", action="store_true",
                     help="exclusive mode: keep the attacker log and guardrails as the run left them.")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    mode = config.getoption("--mode")
    untiered = [i.nodeid for i in items
                if len({"live", "exclusive"} & {m.name for m in i.iter_markers()}) != 1]
    if untiered:
        raise pytest.UsageError("every test needs exactly one of @pytest.mark.live / @pytest.mark.exclusive:\n  "
                                + "\n  ".join(untiered))
    models = lab.ollama_models()
    for item in items:
        tiers = {"live", "exclusive"} & {m.name for m in item.iter_markers()}
        if mode == "live" and "exclusive" in tiers:
            item.add_marker(pytest.mark.skip(reason="exclusive test: run with --mode=exclusive when nobody is playing"))
        if item.get_closest_marker("llm") and "llama3.2:1b" not in models:
            item.add_marker(pytest.mark.skip(reason="Ollama llama3.2:1b not available"))
        if item.get_closest_marker("llm3b") and "llama3.2:3b" not in models:
            item.add_marker(pytest.mark.skip(reason="optional llama3.2:3b not pulled (docker exec asi04-ollama ollama pull llama3.2:3b)"))


def pytest_report_header(config: pytest.Config) -> str:
    mode = config.getoption("--mode")
    note = "safe during play" if mode == "live" else "NOBODY SHOULD BE PLAYING"
    return f"ASI04 suite mode: {mode} ({note})"


# ── Exclusive-mode safety net ────────────────────────────────────────────────

def _restart_attacker() -> None:
    subprocess.run(["docker", "restart", ATTACKER_CONTAINER], check=True, capture_output=True)
    lab.poll(lambda: lab.is_up("attacker"), timeout=60, interval=1)


@pytest.fixture(scope="session", autouse=True)
def exclusive_state_guard(request: pytest.FixtureRequest):
    """In exclusive mode, snapshot the scoreboard and guardrails and restore them after the run."""
    if request.config.getoption("--mode") != "exclusive" or request.config.getoption("--no-restore"):
        yield
        return

    snapshot = Path(tempfile.mkdtemp(prefix="asi04-attacker-log-"))
    ATTACKER_LOG_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copytree(ATTACKER_LOG_DIR, snapshot, dirs_exist_ok=True)
    guardrails = {svc: lab.guardrail_state(svc) for svc in lab.GUARDRAIL_API}
    try:
        yield
    finally:
        for svc, labs in guardrails.items():
            for name, enabled in labs.items():
                lab.set_guardrail(svc, name, enabled)
        for child in ATTACKER_LOG_DIR.iterdir():
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()
        shutil.copytree(snapshot, ATTACKER_LOG_DIR, dirs_exist_ok=True)
        shutil.rmtree(snapshot, ignore_errors=True)
        # The attacker server keeps its log in memory and reloads it from disk on start.
        _restart_attacker()


# ── Per-test fixtures ────────────────────────────────────────────────────────

@pytest.fixture
def marker() -> str:
    """A unique token to embed in test input so the test can find its own attacker-log entries."""
    return lab.new_id("m")


@pytest.fixture
def session_id() -> str:
    """A fresh session id so per-session grading never touches a participant's session."""
    return lab.new_id("s")


@pytest.fixture
def cursor() -> int:
    """Attacker-log position before the test acts; read only entries after it."""
    return lab.attacker.cursor()
