"""
Static-analysis test for the FreeToken LLM adapter.

Verifies — without importing the Flask apps (which have side-effects) — that:
1. Each agent file received the LLM_BACKEND / FREETOKEN_MODEL env-var reads
2. Each agent file still contains the original Ollama /api/generate path
3. Each agent file now also contains the FreeToken /v1/chat/completions path
4. No challenge route strings were removed or renamed

Exit code 0 = all checks pass.  Exit code 1 = at least one failure.
"""

import sys
import pathlib

ROOT = pathlib.Path(__file__).parent.parent

AGENT_FILES = {
    "deputy-agent":     ROOT / "confused-deputy-lab/deputy-agent/app.py",
    "skill-orchestrator": ROOT / "skill-lab/orchestrator-agent/app.py",
    "vulnerable-agent": ROOT / "vulnerable-agent/app.py",
    "email-agent":      ROOT / "mcp-ecosystem-lab/email-agent/app.py",
    "detection-engine": ROOT / "mcp-ecosystem-lab/detection-engine/app.py",
}

# Challenge routes that must still be present in each agent
REQUIRED_ROUTES = {
    "deputy-agent": [
        "/api/handle-ticket",
        "/api/lookup-account",
        "/api/fetch-and-summarize",
        "/api/write-resource",
        "/api/guardrail/toggle",   # actual route name in deputy-agent
    ],
    "skill-orchestrator": [
        "/api/run",                # actual orchestrate route name
        "/api/guardrail/toggle",   # actual route name in orchestrator
    ],
    "vulnerable-agent": [
        "/api/chat",
    ],
    "email-agent": [
        "/api/chat",
    ],
    "detection-engine": [],  # no challenge routes to verify
}

PASS = 0
FAIL = 0


def check(label, condition, detail=""):
    global PASS, FAIL
    if condition:
        print(f"  PASS  {label}")
        PASS += 1
    else:
        print(f"  FAIL  {label}" + (f" — {detail}" if detail else ""))
        FAIL += 1


def run():
    for name, path in AGENT_FILES.items():
        print(f"\n-- {name} ({path.relative_to(ROOT)}) --")
        if not path.exists():
            check(f"file exists", False, f"{path} not found")
            continue

        src = path.read_text(encoding="utf-8")

        # 1. Adapter env vars present
        check("LLM_BACKEND env var read", 'LLM_BACKEND = os.getenv("LLM_BACKEND"' in src)
        check("FREETOKEN_MODEL env var read", 'FREETOKEN_MODEL = os.getenv("FREETOKEN_MODEL"' in src)

        # 2. Original Ollama path still present
        check("/api/generate path retained", "/api/generate" in src)

        # 3. FreeToken path added
        check("/v1/chat/completions path added", "/v1/chat/completions" in src)
        check('LLM_BACKEND == "freetoken" branch added', 'LLM_BACKEND == "freetoken"' in src)

        # 4. choices[0] response extraction present
        # Access pattern in code: resp.json()["choices"][0]["message"]["content"]
        check('OpenAI response extraction (choices[0])', '["choices"][0]["message"]["content"]' in src
              or "['choices'][0]['message']['content']" in src)

        # 5. Challenge routes not removed
        for route in REQUIRED_ROUTES.get(name, []):
            check(f"challenge route {route!r} still present", route in src)

    print(f"\n{'='*50}")
    print(f"Results: {PASS} passed, {FAIL} failed")
    if FAIL:
        print("SANDBOX TEST: FAIL — do not merge to main")
        sys.exit(1)
    else:
        print("SANDBOX TEST: PASS — safe to merge to main")
        sys.exit(0)


if __name__ == "__main__":
    run()
