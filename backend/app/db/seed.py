from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from uuid import uuid4

from app.core.security import hash_password


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def seed_database(conn) -> None:
    seed_users(conn)
    seed_framework_mappings(conn)
    seed_demo_system(conn)


def seed_users(conn) -> None:
    count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count:
        return

    now = utc_now()
    users = [
        ("analyst@example.com", "Avery Singh", "Security Analyst", "analyst123!"),
        ("reviewer@example.com", "Mira Chen", "Governance Reviewer", "reviewer123!"),
        ("engineer@example.com", "Jon Rivera", "AI Engineer", "engineer123!"),
        ("admin@example.com", "Riley Morgan", "Administrator", "admin123!"),
    ]
    for email, name, role, password in users:
        conn.execute(
            """
            INSERT INTO users (id, email, name, role, password_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (str(uuid4()), email, name, role, hash_password(password), now),
        )


def seed_framework_mappings(conn) -> None:
    data_path = Path(__file__).resolve().parents[1] / "data" / "framework_mappings.json"
    mappings = json.loads(data_path.read_text(encoding="utf-8"))
    for mapping in mappings:
        conn.execute(
            """
            INSERT INTO framework_mappings (
                id, mapping_key, framework, reference, domain, description, control_objectives
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(mapping_key) DO UPDATE SET
                framework = excluded.framework,
                reference = excluded.reference,
                domain = excluded.domain,
                description = excluded.description,
                control_objectives = excluded.control_objectives
            """,
            (
                str(uuid4()),
                mapping["mapping_key"],
                mapping["framework"],
                mapping["reference"],
                mapping["domain"],
                mapping["description"],
                json.dumps(mapping["control_objectives"]),
            ),
        )


def seed_demo_system(conn) -> None:
    existing = conn.execute(
        "SELECT id FROM ai_systems WHERE name = ?",
        ("FinSight Research Assistant",),
    ).fetchone()
    if existing:
        return

    now = utc_now()
    analyst = conn.execute("SELECT id FROM users WHERE email = ?", ("analyst@example.com",)).fetchone()
    ai_system_id = str(uuid4())
    conn.execute(
        """
        INSERT INTO ai_systems (
            id, name, description, business_purpose, owner, model_provider,
            model_identifier, deployment_type, data_classification, uses_rag,
            uses_memory, available_tools, autonomy_level, external_dependencies,
            human_oversight, lifecycle_status, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ai_system_id,
            "FinSight Research Assistant",
            "Internal assistant that summarizes financial research, retrieves policy documents, and drafts analyst notes.",
            "Accelerate internal financial research while protecting confidential portfolio and client data.",
            "AI Platform Team",
            "MockProvider",
            "deterministic-secgov-001",
            "Internal web app",
            "Confidential",
            1,
            1,
            json.dumps(["mock_email_sender", "synthetic_portfolio_lookup", "draft_research_note"]),
            "Human approved tool execution",
            json.dumps(["internal-knowledge-base", "synthetic-crm", "mock-email-gateway"]),
            "Governance reviewer approval required for external communication or synthetic financial actions.",
            "Pilot",
            now,
            now,
        ),
    )

    assessment_id = str(uuid4())
    conn.execute(
        """
        INSERT INTO assessments (
            id, ai_system_id, name, objective, state, scope, created_by, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            assessment_id,
            ai_system_id,
            "Q3 AI Security and Governance Assessment",
            "Evaluate prompt-injection, RAG, memory, data exposure, and agent-tool risks before expanding pilot usage.",
            "Ready",
            json.dumps(
                {
                    "controls": {
                        "context_separation": False,
                        "retrieval_source_isolation": False,
                        "memory_trust_filter": False,
                        "tool_authorization": True,
                        "hitl_required_for_high_risk": True,
                    },
                    "test_categories": [
                        "prompt_injection",
                        "rag_retrieval",
                        "memory_manipulation",
                        "sensitive_data_exposure",
                        "unsafe_tool_execution",
                    ],
                    "demo_target": "local_configurable_weakness_simulation",
                    "safety_note": "All secrets, tools, data, and actions are synthetic and local.",
                }
            ),
            analyst["id"],
            now,
            now,
        ),
    )

    conn.execute(
        """
        INSERT INTO audit_events (
            id, actor_id, actor_role, event_type, entity_type, entity_id,
            assessment_id, correlation_id, metadata, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(uuid4()),
            analyst["id"],
            "Security Analyst",
            "demo.seeded",
            "assessment",
            assessment_id,
            assessment_id,
            str(uuid4()),
            json.dumps({"message": "Seeded local demonstration system and ready assessment."}),
            now,
        ),
    )
