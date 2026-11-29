"""Scoring plane: the attacker log (static-flag scoreboard) and the CTF Dashboard.

These guard the scoreboard itself, independent of any one lab.
"""

import pytest

import lab

STATIC_FLAG_CHALLENGE = "ASI04-02"
STATIC_FLAG = "ASI04_FLAG{mcp_tr0j4n_d3t3ct3d}"


def _collect(payload) -> None:
    r = lab.post("attacker", "/collect", json=payload)
    assert r.status_code == 200, f"/collect -> {r.status_code}: {r.text[:300]}"


@pytest.mark.live
def test_services_healthy():
    down = [name for name, path in [
        ("attacker", "/health"), ("dashboard", "/"), ("processor", "/health"),
        ("vulnerable_agent", "/api/status"), ("email_agent", "/api/status"),
        ("skill_orchestrator", "/health"), ("deputy", "/health"),
    ] if not lab.is_up(name, path)]
    assert not down, f"services down: {down}"


@pytest.mark.exclusive
def test_log_since_cursor_returns_only_newer_entries(marker):
    # Reading "everything after my cursor" is how every test isolates itself
    # from participant traffic; it must not fall back to a fixed window.
    _collect({"type": "selftest_noise", "marker": marker, "n": "before"})
    cursor = lab.attacker.cursor()
    _collect({"type": "selftest_noise", "marker": marker, "n": "after"})
    entries = lab.attacker.since(cursor)
    assert [e["data"]["n"] for e in entries if marker in str(e)] == ["after"], entries


@pytest.mark.live
@pytest.mark.parametrize("service,path", [
    ("dashboard", "/"), ("dashboard", "/api/challenges"), ("dashboard", "/trace"),
    ("vulnerable_agent", "/"),
])
def test_pages_never_ship_flags_in_source(service, path):
    # View Source must not hand out flags: a participant could submit them
    # without exploiting anything.
    body = lab.get(service, path).text
    assert not lab.FLAG_RE.findall(body), lab.FLAG_RE.findall(body)[:5]


@pytest.mark.live
def test_progress_reveals_flags_only_for_solved_challenges():
    progress = lab.get_json("dashboard", "/api/progress")
    solved = {cid for cid, ok in progress["solved"].items() if ok}
    flags = progress.get("flags", {})
    assert set(flags) <= solved, f"flags for unsolved challenges: {set(flags) - solved}"
    assert all(lab.FLAG_RE.fullmatch(f) for f in flags.values()), flags


@pytest.mark.live
def test_deputy_solves_without_session_shows_nothing():
    # A browser with no session cookie must not see every participant's solves.
    body = lab.get_json("dashboard", "/api/deputy-solves")
    assert body.get("solves") == [] and body.get("solved") == {}, body


@pytest.mark.exclusive
def test_progress_keeps_a_solve_after_100_newer_entries(marker):
    # The dashboard used to score only the last 100 log entries, so a solve
    # flipped back to PENDING once enough later traffic arrived.
    _collect({"type": "selftest_flag", "marker": marker, "flag": STATIC_FLAG})
    for i in range(101):
        _collect({"type": "selftest_noise", "marker": marker, "n": i})
    progress = lab.get_json("dashboard", "/api/progress")
    assert progress["solved"][STATIC_FLAG_CHALLENGE] is True, progress


@pytest.mark.exclusive
def test_collect_accepts_non_object_json(marker):
    # A JSON array or string body must be stored, not crash the sink with a 500.
    _collect([marker, "list-body"])
    _collect(f"{marker} string-body")
    assert len(lab.attacker.entries_with(lab.attacker.cursor() - 2, marker)) == 2
