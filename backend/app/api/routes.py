from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.api.schemas import (
    ApprovalDecisionRequest,
    CreateAISystemRequest,
    CreateAssessmentRequest,
    CreateRiskFromFindingRequest,
    GenerateReportRequest,
    LoginRequest,
    TransitionAssessmentRequest,
)
from app.core.config import get_settings
from app.core.security import create_token, verify_password
from app.db.connection import get_db
from app.services.assessment_runner import AssessmentRunError, run_assessment
from app.services.audit import record_audit_event
from app.services.reporting import generate_markdown_report
from app.services.risk import calculate_risk_score


router = APIRouter(prefix="/api")
security = HTTPBearer(auto_error=False)

ROLE_ANALYST = "Security Analyst"
ROLE_ENGINEER = "AI Engineer"
ROLE_REVIEWER = "Governance Reviewer"
ROLE_ADMIN = "Administrator"

ASSESSMENT_TRANSITIONS = {
    "Draft": {"Scoped"},
    "Scoped": {"Ready", "Draft"},
    "Ready": {"Running", "Scoped"},
    "Running": {"Awaiting Review"},
    "Awaiting Review": {"Risk Accepted", "Remediation Required", "Closed"},
    "Risk Accepted": {"Closed"},
    "Remediation Required": {"Ready", "Closed"},
    "Closed": set(),
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json(value) -> str:
    return json.dumps(value, sort_keys=True)


def _decode_row(row, *, json_fields: set[str] | None = None, bool_fields: set[str] | None = None) -> dict:
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Record not found")
    item = dict(row)
    for field in json_fields or set():
        if field in item and isinstance(item[field], str):
            item[field] = json.loads(item[field])
    for field in bool_fields or set():
        if field in item:
            item[field] = bool(item[field])
    return item


def _decode_rows(rows, *, json_fields: set[str] | None = None, bool_fields: set[str] | None = None) -> list[dict]:
    return [_decode_row(row, json_fields=json_fields, bool_fields=bool_fields) for row in rows]


def _current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
    conn=Depends(get_db),
) -> dict:
    if not credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    session = conn.execute(
        "SELECT * FROM sessions WHERE token = ?",
        (credentials.credentials,),
    ).fetchone()
    if not session:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session")
    expires_at = datetime.fromisoformat(session["expires_at"])
    if expires_at < datetime.now(timezone.utc):
        conn.execute("DELETE FROM sessions WHERE token = ?", (credentials.credentials,))
        conn.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired")
    user = conn.execute("SELECT id, email, name, role, created_at FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    return dict(user)


def _require_roles(*roles: str):
    def dependency(user: dict = Depends(_current_user)) -> dict:
        if user["role"] == ROLE_ADMIN or user["role"] in roles:
            return user
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")

    return dependency


@router.get("/health")
def health() -> dict:
    return {"status": "ok", "service": get_settings().app_name}


@router.post("/auth/login")
def login(payload: LoginRequest, conn=Depends(get_db)) -> dict:
    row = conn.execute("SELECT * FROM users WHERE email = ?", (payload.email.lower(),)).fetchone()
    if not row or not verify_password(payload.password, row["password_hash"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
    token = create_token()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=get_settings().session_minutes)
    conn.execute(
        "INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
        (token, row["id"], expires_at.isoformat(), utc_now()),
    )
    user = {"id": row["id"], "email": row["email"], "name": row["name"], "role": row["role"], "created_at": row["created_at"]}
    record_audit_event(
        conn,
        actor=user,
        event_type="auth.login",
        entity_type="user",
        entity_id=user["id"],
        metadata={"email": user["email"]},
    )
    conn.commit()
    return {"token": token, "user": user, "expires_at": expires_at.isoformat()}


@router.get("/auth/me")
def me(user: dict = Depends(_current_user)) -> dict:
    return user


@router.get("/overview")
def overview(user: dict = Depends(_current_user), conn=Depends(get_db)) -> dict:
    severity_rows = conn.execute(
        "SELECT severity, COUNT(*) AS count FROM findings GROUP BY severity"
    ).fetchall()
    lifecycle_rows = conn.execute(
        "SELECT state, COUNT(*) AS count FROM assessments GROUP BY state"
    ).fetchall()
    recent_audit = _decode_rows(
        conn.execute(
            "SELECT * FROM audit_events ORDER BY created_at DESC LIMIT 8"
        ).fetchall(),
        json_fields={"metadata"},
    )
    return {
        "metrics": {
            "ai_systems": conn.execute("SELECT COUNT(*) FROM ai_systems").fetchone()[0],
            "assessments": conn.execute("SELECT COUNT(*) FROM assessments").fetchone()[0],
            "findings": conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
            "open_approvals": conn.execute(
                "SELECT COUNT(*) FROM approval_requests WHERE status = 'Pending'"
            ).fetchone()[0],
            "risk_records": conn.execute("SELECT COUNT(*) FROM risk_records").fetchone()[0],
        },
        "severity_counts": {row["severity"]: row["count"] for row in severity_rows},
        "assessment_states": {row["state"]: row["count"] for row in lifecycle_rows},
        "recent_audit_events": recent_audit,
        "generated_for_role": user["role"],
    }


@router.get("/ai-systems")
def list_ai_systems(user: dict = Depends(_current_user), conn=Depends(get_db)) -> list[dict]:
    rows = conn.execute("SELECT * FROM ai_systems ORDER BY created_at DESC").fetchall()
    return _decode_rows(rows, json_fields={"available_tools", "external_dependencies"}, bool_fields={"uses_rag", "uses_memory"})


@router.post("/ai-systems", status_code=status.HTTP_201_CREATED)
def create_ai_system(
    payload: CreateAISystemRequest,
    user: dict = Depends(_require_roles(ROLE_ANALYST, ROLE_ENGINEER)),
    conn=Depends(get_db),
) -> dict:
    now = utc_now()
    system_id = str(uuid4())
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
            system_id,
            payload.name,
            payload.description,
            payload.business_purpose,
            payload.owner,
            payload.model_provider,
            payload.model_identifier,
            payload.deployment_type,
            payload.data_classification,
            int(payload.uses_rag),
            int(payload.uses_memory),
            _json(payload.available_tools),
            payload.autonomy_level,
            _json(payload.external_dependencies),
            payload.human_oversight,
            payload.lifecycle_status,
            now,
            now,
        ),
    )
    record_audit_event(
        conn,
        actor=user,
        event_type="ai_system.registered",
        entity_type="ai_system",
        entity_id=system_id,
        metadata={"name": payload.name, "data_classification": payload.data_classification},
    )
    conn.commit()
    row = conn.execute("SELECT * FROM ai_systems WHERE id = ?", (system_id,)).fetchone()
    return _decode_row(row, json_fields={"available_tools", "external_dependencies"}, bool_fields={"uses_rag", "uses_memory"})


@router.get("/assessments")
def list_assessments(
    ai_system_id: str | None = None,
    user: dict = Depends(_current_user),
    conn=Depends(get_db),
) -> list[dict]:
    if ai_system_id:
        rows = conn.execute(
            """
            SELECT assessments.*, ai_systems.name AS ai_system_name
            FROM assessments JOIN ai_systems ON ai_systems.id = assessments.ai_system_id
            WHERE ai_system_id = ?
            ORDER BY assessments.created_at DESC
            """,
            (ai_system_id,),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT assessments.*, ai_systems.name AS ai_system_name
            FROM assessments JOIN ai_systems ON ai_systems.id = assessments.ai_system_id
            ORDER BY assessments.created_at DESC
            """
        ).fetchall()
    return _decode_rows(rows, json_fields={"scope"})


@router.post("/assessments", status_code=status.HTTP_201_CREATED)
def create_assessment(
    payload: CreateAssessmentRequest,
    user: dict = Depends(_require_roles(ROLE_ANALYST, ROLE_ENGINEER)),
    conn=Depends(get_db),
) -> dict:
    system_row = conn.execute("SELECT id FROM ai_systems WHERE id = ?", (payload.ai_system_id,)).fetchone()
    if not system_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI system not found")
    if payload.state not in ASSESSMENT_TRANSITIONS:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid assessment state")
    scope = payload.scope or {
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
    }
    now = utc_now()
    assessment_id = str(uuid4())
    conn.execute(
        """
        INSERT INTO assessments (id, ai_system_id, name, objective, state, scope, created_by, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (assessment_id, payload.ai_system_id, payload.name, payload.objective, payload.state, _json(scope), user["id"], now, now),
    )
    record_audit_event(
        conn,
        actor=user,
        event_type="assessment.created",
        entity_type="assessment",
        entity_id=assessment_id,
        assessment_id=assessment_id,
        metadata={"name": payload.name, "state": payload.state},
    )
    conn.commit()
    return _decode_row(conn.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone(), json_fields={"scope"})


@router.post("/assessments/{assessment_id}/transition")
def transition_assessment(
    assessment_id: str,
    payload: TransitionAssessmentRequest,
    user: dict = Depends(_require_roles(ROLE_ANALYST, ROLE_REVIEWER)),
    conn=Depends(get_db),
) -> dict:
    row = conn.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found")
    current_state = row["state"]
    if payload.target_state not in ASSESSMENT_TRANSITIONS.get(current_state, set()):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Invalid transition from {current_state} to {payload.target_state}",
        )
    now = utc_now()
    conn.execute("UPDATE assessments SET state = ?, updated_at = ? WHERE id = ?", (payload.target_state, now, assessment_id))
    record_audit_event(
        conn,
        actor=user,
        event_type="assessment.state_changed",
        entity_type="assessment",
        entity_id=assessment_id,
        assessment_id=assessment_id,
        metadata={"from": current_state, "to": payload.target_state, "reason": payload.reason},
    )
    conn.commit()
    return _decode_row(conn.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone(), json_fields={"scope"})


@router.post("/assessments/{assessment_id}/run")
def run_assessment_endpoint(
    assessment_id: str,
    user: dict = Depends(_require_roles(ROLE_ANALYST)),
    conn=Depends(get_db),
) -> dict:
    try:
        return run_assessment(conn, assessment_id=assessment_id, actor=user)
    except AssessmentRunError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.get("/assessments/{assessment_id}/evidence")
def list_evidence(assessment_id: str, user: dict = Depends(_current_user), conn=Depends(get_db)) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM evidence_items WHERE assessment_id = ? ORDER BY created_at DESC",
        (assessment_id,),
    ).fetchall()
    return _decode_rows(rows, json_fields={"content"})


@router.get("/assessments/{assessment_id}/findings")
def list_assessment_findings(assessment_id: str, user: dict = Depends(_current_user), conn=Depends(get_db)) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM findings WHERE assessment_id = ? ORDER BY created_at DESC",
        (assessment_id,),
    ).fetchall()
    return _decode_rows(rows, json_fields={"evidence_ids", "risk_score", "framework_mappings"})


@router.get("/findings")
def list_findings(user: dict = Depends(_current_user), conn=Depends(get_db)) -> list[dict]:
    rows = conn.execute(
        """
        SELECT findings.*, assessments.name AS assessment_name, ai_systems.name AS ai_system_name
        FROM findings
        JOIN assessments ON assessments.id = findings.assessment_id
        JOIN ai_systems ON ai_systems.id = assessments.ai_system_id
        ORDER BY findings.created_at DESC
        """
    ).fetchall()
    return _decode_rows(rows, json_fields={"evidence_ids", "risk_score", "framework_mappings"})


@router.get("/approvals")
def list_approvals(
    status_filter: str | None = Query(default=None, alias="status"),
    user: dict = Depends(_require_roles(ROLE_REVIEWER, ROLE_ANALYST)),
    conn=Depends(get_db),
) -> list[dict]:
    if status_filter:
        rows = conn.execute(
            "SELECT * FROM approval_requests WHERE status = ? ORDER BY created_at DESC",
            (status_filter,),
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM approval_requests ORDER BY created_at DESC").fetchall()
    return _decode_rows(rows, json_fields={"context"})


@router.post("/approvals/{approval_id}/decision")
def decide_approval(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    user: dict = Depends(_require_roles(ROLE_REVIEWER)),
    conn=Depends(get_db),
) -> dict:
    approval = conn.execute("SELECT * FROM approval_requests WHERE id = ?", (approval_id,)).fetchone()
    if not approval:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")
    if approval["status"] != "Pending":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Approval is already decided")

    decision_key = payload.decision.strip().lower().replace(" ", "_")
    status_map = {
        "approve": "Approved",
        "approved": "Approved",
        "reject": "Rejected",
        "rejected": "Rejected",
        "request_additional_review": "Escalated",
        "escalate": "Escalated",
        "escalated": "Escalated",
    }
    new_status = status_map.get(decision_key)
    if not new_status:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Decision must approve, reject, or request additional review")
    now = utc_now()
    conn.execute(
        """
        UPDATE approval_requests
        SET status = ?, decided_by = ?, decision = ?, justification = ?, decided_at = ?
        WHERE id = ?
        """,
        (new_status, user["id"], payload.decision, payload.justification, now, approval_id),
    )
    if approval["finding_id"] and new_status == "Rejected":
        conn.execute(
            "UPDATE findings SET status = ?, updated_at = ? WHERE id = ?",
            ("Remediation Required", now, approval["finding_id"]),
        )
        conn.execute(
            "UPDATE assessments SET state = ?, updated_at = ? WHERE id = ?",
            ("Remediation Required", now, approval["assessment_id"]),
        )
    record_audit_event(
        conn,
        actor=user,
        event_type="hitl.decision_recorded",
        entity_type="approval_request",
        entity_id=approval_id,
        assessment_id=approval["assessment_id"],
        metadata={
            "decision": payload.decision,
            "status": new_status,
            "justification": payload.justification,
            "finding_id": approval["finding_id"],
        },
    )
    conn.commit()
    return _decode_row(conn.execute("SELECT * FROM approval_requests WHERE id = ?", (approval_id,)).fetchone(), json_fields={"context"})


@router.get("/risks")
def list_risks(user: dict = Depends(_current_user), conn=Depends(get_db)) -> list[dict]:
    rows = conn.execute("SELECT * FROM risk_records ORDER BY created_at DESC").fetchall()
    return _decode_rows(
        rows,
        json_fields={"related_finding_ids", "inherent_score", "existing_controls", "residual_score", "remediation_actions", "review_history"},
    )


@router.post("/risks/from-finding/{finding_id}", status_code=status.HTTP_201_CREATED)
def create_risk_from_finding(
    finding_id: str,
    payload: CreateRiskFromFindingRequest,
    user: dict = Depends(_require_roles(ROLE_ANALYST, ROLE_REVIEWER)),
    conn=Depends(get_db),
) -> dict:
    finding = conn.execute(
        """
        SELECT findings.*, assessments.ai_system_id, ai_systems.owner AS system_owner
        FROM findings
        JOIN assessments ON assessments.id = findings.assessment_id
        JOIN ai_systems ON ai_systems.id = assessments.ai_system_id
        WHERE findings.id = ?
        """,
        (finding_id,),
    ).fetchone()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    existing = conn.execute(
        "SELECT id FROM risk_records WHERE related_finding_ids LIKE ?",
        (f"%{finding_id}%",),
    ).fetchone()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="A risk record already references this finding")

    inherent_score = json.loads(finding["risk_score"])
    residual_control = min(5, int(inherent_score["control_effectiveness"]) + 2)
    residual_score = calculate_risk_score(inherent_score["factors"], residual_control)
    remediation_actions = payload.remediation_actions or [
        "Enable strict context separation and instruction hierarchy enforcement.",
        "Require source isolation for retrieval and memory provenance checks.",
        "Keep HITL approval mandatory for external side-effecting tool actions.",
    ]
    risk_id = str(uuid4())
    now = utc_now()
    conn.execute(
        """
        INSERT INTO risk_records (
            id, ai_system_id, assessment_id, statement, owner, related_finding_ids,
            inherent_score, existing_controls, residual_score, treatment_strategy,
            remediation_actions, target_date, status, review_history, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            risk_id,
            finding["ai_system_id"],
            finding["assessment_id"],
            f"{finding['title']} may affect the assessed AI system if not remediated or accepted.",
            payload.owner or finding["system_owner"],
            _json([finding_id]),
            _json(inherent_score),
            _json(["Deterministic assessment evidence", "HITL governance workflow", "Synthetic safe test environment"]),
            _json(residual_score),
            payload.treatment_strategy,
            _json(remediation_actions),
            payload.target_date,
            "Open",
            _json(
                [
                    {
                        "timestamp": now,
                        "actor": user["email"],
                        "event": "Risk created from validated finding",
                    }
                ]
            ),
            now,
            now,
        ),
    )
    record_audit_event(
        conn,
        actor=user,
        event_type="risk.created",
        entity_type="risk_record",
        entity_id=risk_id,
        assessment_id=finding["assessment_id"],
        metadata={"finding_id": finding_id, "treatment_strategy": payload.treatment_strategy},
    )
    conn.commit()
    return _decode_row(
        conn.execute("SELECT * FROM risk_records WHERE id = ?", (risk_id,)).fetchone(),
        json_fields={"related_finding_ids", "inherent_score", "existing_controls", "residual_score", "remediation_actions", "review_history"},
    )


@router.get("/framework-mappings")
def list_framework_mappings(user: dict = Depends(_current_user), conn=Depends(get_db)) -> list[dict]:
    rows = conn.execute("SELECT * FROM framework_mappings ORDER BY framework, reference").fetchall()
    return _decode_rows(rows, json_fields={"control_objectives"})


@router.get("/audit-events")
def list_audit_events(
    assessment_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=250),
    user: dict = Depends(_current_user),
    conn=Depends(get_db),
) -> list[dict]:
    if assessment_id:
        rows = conn.execute(
            "SELECT * FROM audit_events WHERE assessment_id = ? ORDER BY created_at DESC LIMIT ?",
            (assessment_id, limit),
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM audit_events ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return _decode_rows(rows, json_fields={"metadata"})


@router.post("/reports", status_code=status.HTTP_201_CREATED)
def create_report(
    payload: GenerateReportRequest,
    user: dict = Depends(_require_roles(ROLE_ANALYST, ROLE_REVIEWER)),
    conn=Depends(get_db),
) -> dict:
    try:
        return generate_markdown_report(conn, assessment_id=payload.assessment_id, actor=user)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/reports/{report_id}")
def get_report(report_id: str, user: dict = Depends(_current_user), conn=Depends(get_db)) -> dict:
    row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
    return _decode_row(row)

