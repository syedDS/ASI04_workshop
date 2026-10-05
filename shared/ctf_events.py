"""
Shared CTF event publisher.

Vulnerable services import this (mounted read-only at /app/shared, see
docker-compose.yml) to publish a fact about what happened - never a
pass/fail verdict. Grading is decided entirely by ctf-event-processor's
detectors, not by the publishing service.

Events are HMAC-signed with a per-service key (CTF_EVENT_HMAC_KEY) and POSTed
to the ctf-event-processor ingest endpoint (CTF_EVENT_PROCESSOR_URL). The
processor rejects unsigned or wrongly-signed events. Publishing services no
longer talk to Redis directly - only the processor (on the mgmt network)
writes to the Redis event stream, so an agent cannot forge a solve or reach
the grading store.
"""

import datetime
import hashlib
import hmac
import json
import os
import uuid

import requests

SCHEMA_VERSION = 1
INGEST_TIMEOUT = 3


class EventPublisher:
    def __init__(self, redis_url: str, module: str, service: str):
        # `redis_url` is kept for backward-compatible call sites; events now go
        # to the processor's signed ingest endpoint, not directly to Redis.
        self.module = module
        self.service = service
        base = os.getenv("CTF_EVENT_PROCESSOR_URL", "http://ctf-event-processor:5095")
        self._ingest_url = base.rstrip("/") + "/ingest"
        self._hmac_key = os.getenv("CTF_EVENT_HMAC_KEY", "").encode()

    def publish(self, challenge_id: str, session_id: str, action: str, payload: dict) -> str:
        """Publish one event. Never raises - a processor outage must not break
        the exploit flow it's observing. Returns the event_id, or "" on failure."""
        event_id = str(uuid.uuid4())
        event = {
            "schema_version": SCHEMA_VERSION,
            "event_id": event_id,
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "module": self.module,
            "challenge_id": challenge_id,
            "service": self.service,
            "session_id": session_id,
            "action": action,
            "payload": _truncate_payload(payload),
        }
        try:
            # Sign the exact bytes we send; the processor verifies over the raw
            # request body, so there is no canonicalization mismatch.
            body = json.dumps(event, separators=(",", ":"), sort_keys=True).encode()
            signature = hmac.new(self._hmac_key, body, hashlib.sha256).hexdigest()
            resp = requests.post(
                self._ingest_url,
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "X-CTF-Service": self.service,
                    "X-CTF-Signature": signature,
                },
                timeout=INGEST_TIMEOUT,
            )
            return event_id if resp.status_code < 300 else ""
        except Exception:
            return ""


def _truncate_payload(payload: dict, max_chars: int = 2000) -> dict:
    truncated = {}
    for key, value in payload.items():
        if isinstance(value, str) and len(value) > max_chars:
            truncated[key] = value[:max_chars]
        else:
            truncated[key] = value
    return truncated
