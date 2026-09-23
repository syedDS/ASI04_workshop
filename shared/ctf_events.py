"""
Shared CTF event publisher.

Vulnerable services import this (mounted read-only at /app/shared, see
docker-compose.yml) to publish a fact about what happened — never a
pass/fail verdict. Grading is decided entirely by ctf-event-processor's
detectors, not by the publishing service.
"""

import datetime
import json
import uuid

import redis

SCHEMA_VERSION = 1
STREAM_NAME = "ctf:events"


class EventPublisher:
    def __init__(self, redis_url: str, module: str, service: str):
        self.module = module
        self.service = service
        self._redis_url = redis_url
        self._client = None

    def _get_client(self):
        if self._client is None:
            self._client = redis.from_url(self._redis_url, socket_connect_timeout=2)
        return self._client

    def publish(self, challenge_id: str, session_id: str, action: str, payload: dict) -> str:
        """Publish one event. Never raises — a Redis outage must not break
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
            self._get_client().xadd(STREAM_NAME, {"data": json.dumps(event)})
            return event_id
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
