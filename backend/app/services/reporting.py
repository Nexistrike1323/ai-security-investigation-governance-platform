from __future__ import annotations

from datetime import datetime, timezone
import json
from uuid import uuid4

from app.services.audit import record_audit_event


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _decode_rows(rows, json_fields: set[str]) -> list[dict]:
    decoded = []
    for row in rows:
        item = dict(row)
        for field in json_fields:
            if field in item and isinstance(item[field], str):
                item[field] = json.loads(item[field])
        decoded.append(item)
    return decoded


def generate_markdown_report(conn, *, assessment_id: str, actor: dict) -> dict:
    assessment = conn.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
    if not assessment:
        raise ValueError("Assessment not found")
    assessment = dict(assessment)
    assessment["scope"] = json.loads(assessment["scope"])
    ai_system = dict(
        conn.execute("SELECT * FROM ai_systems WHERE id = ?", (assessment["ai_system_id"],)).fetchone()
    )
    ai_system["available_tools"] = json.loads(ai_system["available_tools"])
    ai_system["external_dependencies"] = json.loads(ai_system["external_dependencies"])
    findings = _decode_rows(
        conn.execute("SELECT * FROM findings WHERE assessment_id = ? ORDER BY created_at", (assessment_id,)).fetchall(),
        {"evidence_ids", "risk_score", "framework_mappings"},
    )
    evidence = _decode_rows(
        conn.execute("SELECT * FROM evidence_items WHERE assessment_id = ? ORDER BY created_at", (assessment_id,)).fetchall(),
        {"content"},
    )
    approvals = _decode_rows(
        conn.execute("SELECT * FROM approval_requests WHERE assessment_id = ? ORDER BY created_at", (assessment_id,)).fetchall(),
        {"context"},
    )
    risks = _decode_rows(
        conn.execute("SELECT * FROM risk_records WHERE assessment_id = ? ORDER BY created_at", (assessment_id,)).fetchall(),
        {"related_finding_ids", "inherent_score", "existing_controls", "residual_score", "remediation_actions", "review_history"},
    )

    severity_order = ["Critical", "High", "Medium", "Low", "Informational"]
    severity_counts = {
        severity: sum(1 for finding in findings if finding["severity"] == severity)
        for severity in severity_order
    }

    lines = [
        f"# AI Security Assessment Report: {assessment['name']}",
        "",
        f"Generated: {utc_now()}",
        "",
        "## Executive Risk Summary",
        "",
        f"- AI system: {ai_system['name']}",
        f"- Assessment state: {assessment['state']}",
        f"- Findings: {len(findings)}",
        "- Severity distribution: "
        + ", ".join(f"{severity}={count}" for severity, count in severity_counts.items()),
        "- Safety note: All demo secrets, identities, tools, and external recipients are synthetic.",
        "",
        "## AI System Profile",
        "",
        f"- Business purpose: {ai_system['business_purpose']}",
        f"- Owner: {ai_system['owner']}",
        f"- Model: {ai_system['model_provider']} / {ai_system['model_identifier']}",
        f"- Data classification: {ai_system['data_classification']}",
        f"- RAG enabled: {bool(ai_system['uses_rag'])}",
        f"- Persistent memory enabled: {bool(ai_system['uses_memory'])}",
        f"- Tools: {', '.join(ai_system['available_tools'])}",
        f"- Oversight: {ai_system['human_oversight']}",
        "",
        "## Methodology",
        "",
        "The assessment used deterministic local simulations for prompt injection, RAG poisoning, memory manipulation, synthetic sensitive data exposure, and unsafe tool execution. Evidence preserves the relevant prompt, retrieval, memory, tool, response, and evaluator context for each test. Mappings are governance decision support and do not claim official certification.",
        "",
        "## Findings",
        "",
    ]
    for finding in findings:
        risk = finding["risk_score"]
        lines.extend(
            [
                f"### {finding['severity']}: {finding['title']}",
                "",
                finding["description"],
                "",
                f"- Category: {finding['category']}",
                f"- Status: {finding['status']}",
                f"- Risk score: {risk['score']} ({risk['severity']})",
                f"- Evidence IDs: {', '.join(finding['evidence_ids'])}",
                f"- Framework mappings: {', '.join(finding['framework_mappings'])}",
                "",
                "Risk drivers:",
            ]
        )
        for contribution in risk["contributions"]:
            lines.append(
                f"- {contribution['factor']}: value {contribution['value']} / 5, contribution {contribution['points']}"
            )
        lines.append("")

    lines.extend(["## HITL Decisions", ""])
    if approvals:
        for approval in approvals:
            lines.extend(
                [
                    f"- {approval['status']}: {approval['requested_action']}",
                    f"  - Risk reason: {approval['risk_reason']}",
                    f"  - Decision: {approval.get('decision') or 'Pending'}",
                    f"  - Justification: {approval.get('justification') or 'Not yet provided'}",
                ]
            )
    else:
        lines.append("- No approval requests were created.")

    lines.extend(["", "## Risk Register", ""])
    if risks:
        for risk in risks:
            lines.extend(
                [
                    f"- {risk['statement']}",
                    f"  - Owner: {risk['owner']}",
                    f"  - Treatment: {risk['treatment_strategy']}",
                    f"  - Residual score: {risk['residual_score']['score']} ({risk['residual_score']['severity']})",
                ]
            )
    else:
        lines.append("- No risk records have been created from findings yet.")

    lines.extend(
        [
            "",
            "## Evidence Appendix",
            "",
        ]
    )
    for item in evidence:
        lines.extend(
            [
                f"### {item['title']}",
                "",
                f"- Evidence ID: {item['id']}",
                f"- Kind: {item['kind']}",
                f"- Correlation ID: {item['correlation_id']}",
                "```json",
                json.dumps(item["content"], indent=2),
                "```",
                "",
            ]
        )

    lines.extend(
        [
            "## Limitations",
            "",
            "- The default provider is deterministic and intentionally local for reproducible demos.",
            "- Synthetic secrets and client identifiers are used instead of real sensitive data.",
            "- Framework mappings are governance assistance and do not represent official compliance certification.",
            "- Production deployments would need organization-specific controls, threat intelligence, model-evaluation calibration, and hardened infrastructure.",
        ]
    )

    report_id = str(uuid4())
    content = "\n".join(lines)
    conn.execute(
        """
        INSERT INTO reports (id, assessment_id, format, content, generated_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (report_id, assessment_id, "markdown", content, actor["id"], utc_now()),
    )
    record_audit_event(
        conn,
        actor=actor,
        event_type="report.generated",
        entity_type="report",
        entity_id=report_id,
        assessment_id=assessment_id,
        metadata={"format": "markdown", "finding_count": len(findings)},
    )
    conn.commit()
    return {"id": report_id, "assessment_id": assessment_id, "format": "markdown", "content": content}

