"""
Core module reset - puts Module 1 back to its freshly-started state.

Backs POST /api/admin/reset (see app.py). The lab runs on each participant's
own machine, so a reset is whole-module: the CTF dashboard's "Reset whole lab"
coordinator calls one such endpoint per module. Platform state (attacker log,
ctf-event-processor solves, telemetry) is reset by the coordinator, never here.

This file holds only the generic mechanics (step runner, pip uninstall, peer
reset call). app.py owns the Core state itself and names the steps, so the
reset stays a thin, traceable list rather than reaching into app internals.
Never calls the LLM.
"""

import subprocess
import sys

import requests

MODULE = "core"


def run_steps(steps):
    """Run every step even if an earlier one fails, and report each outcome.

    `steps` is an ordered list of (name, callable). Returns the contract body:
    {"module": "core", "ok": bool, "steps": {name: "ok" | "error: <msg>"}}.
    """
    results = {}
    for name, step in steps:
        try:
            step()
            results[name] = "ok"
        except Exception as e:  # report, keep resetting the rest
            results[name] = f"error: {e}"
    return {
        "module": MODULE,
        "ok": all(v == "ok" for v in results.values()),
        "steps": results,
    }


def uninstall_packages(names, timeout=45):
    """pip-uninstall the lab packages a challenge may have installed.

    Packages that are not installed are skipped by pip (exit code 0), so this
    is idempotent. Uninstalling is what lets a later install fetch and import
    the package again, so the solution path still awards the flag after reset.
    """
    result = subprocess.run(
        [sys.executable, "-m", "pip", "uninstall", "-y", *sorted(names)],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout).strip()[-300:])


def reset_peer(url, timeout=10):
    """POST a Core peer service's own reset endpoint and require a 2xx."""
    resp = requests.post(url, timeout=timeout)
    resp.raise_for_status()
