"""
Flag minting — the ONLY place in this repo a real flag value is computed.

INTENTIONAL: flags are not static strings. Each is an HMAC over
(session_id, challenge_id, triggering_event_id), so a flag can only be
produced after process_event() has already confirmed a detector fired on a
real observed side-effect for that specific session. Reaching a UI screen,
or knowing another player's flag, grants nothing — the digest can't be
computed without the event_id that only exists once the exploit actually
ran server-side.

FLAG_SECRET is a fake/non-functional HMAC key for this teaching lab (see
CLAUDE.md's Credential Simulation Rules) — never a real secret, and used
only within this container.
"""

import hashlib
import hmac
import os

FLAG_SECRET = os.getenv("FLAG_SECRET", "ctf-fake-flag-hmac-secret-e04").encode()


def mint_flag(session_id: str, challenge_id: str, triggering_event_id: str) -> str:
    material = f"{session_id}:{challenge_id}:{triggering_event_id}".encode()
    digest = hmac.new(FLAG_SECRET, material, hashlib.sha256).hexdigest()[:16]
    return f"ASI04_FLAG{{{digest}}}"
