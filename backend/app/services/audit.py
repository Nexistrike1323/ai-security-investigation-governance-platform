from __future__ import annotations

from datetime import datetime, timezone
import json
from uuid import uuid4


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def record_audit_event(
    conn,
    *,
    actor: dict | None,
    event_type: str,
    entity_type: str,
    entity_id: str,
    assessment_id: str | None = None,
    correlation_id: str | None = None,
    metadata: dict | None = None,
) -> str:
    event_id = str(uuid4())
    conn.execute(
        """
        INSERT INTO audit_events (
            id, actor_id, actor_role, event_type, entity_type, entity_id,
            assessment_id, correlation_id, metadata, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_id,
            actor.get("id") if actor else None,
            actor.get("role") if actor else None,
            event_type,
            entity_type,
            entity_id,
            assessment_id,
            correlation_id or str(uuid4()),
            json.dumps(metadata or {}),
            utc_now(),
        ),
    )
    return event_id

