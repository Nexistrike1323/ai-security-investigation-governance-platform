from __future__ import annotations

from pathlib import Path
import sys
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def _login(client: TestClient, email: str, password: str) -> str:
    response = client.post("/api/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return response.json()["token"]


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_sqlite_connection_can_be_used_across_fastapi_worker_threads(tmp_path, monkeypatch):
    monkeypatch.setenv("AISG_DB_PATH", str(tmp_path / "threaded.db"))

    from app.core.config import get_settings

    get_settings.cache_clear()
    from app.db.connection import get_connection, init_db

    init_db()
    conn = get_connection()
    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            count = executor.submit(lambda: conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]).result()
        assert count >= 4
    finally:
        conn.close()


def test_assessment_investigation_governance_vertical_slice(tmp_path, monkeypatch):
    monkeypatch.setenv("AISG_DB_PATH", str(tmp_path / "aisecgov-test.db"))
    monkeypatch.setenv("AISG_ALLOWED_ORIGINS", "http://127.0.0.1:5173,http://127.0.0.1:4173")

    from app.core.config import get_settings

    get_settings.cache_clear()
    from app.main import app

    with TestClient(app) as client:
        analyst_token = _login(client, "analyst@example.com", "analyst123!")
        reviewer_token = _login(client, "reviewer@example.com", "reviewer123!")

        systems = client.get("/api/ai-systems", headers=_headers(analyst_token)).json()
        assert systems[0]["name"] == "FinSight Research Assistant"
        assert systems[0]["uses_rag"] is True

        assessments = client.get("/api/assessments", headers=_headers(analyst_token)).json()
        assessment_id = assessments[0]["id"]
        assert assessments[0]["state"] == "Ready"

        invalid_transition = client.post(
            f"/api/assessments/{assessment_id}/transition",
            headers=_headers(analyst_token),
            json={"target_state": "Closed", "reason": "Should be rejected"},
        )
        assert invalid_transition.status_code == 409

        run = client.post(f"/api/assessments/{assessment_id}/run", headers=_headers(analyst_token))
        assert run.status_code == 200, run.text
        run_summary = run.json()
        assert run_summary["finding_count"] == 5
        assert run_summary["evidence_count"] == 5
        assert run_summary["approval_request_count"] == 1

        findings = client.get(f"/api/assessments/{assessment_id}/findings", headers=_headers(analyst_token)).json()
        assert len(findings) == 5
        assert any(finding["category"] == "rag_retrieval" for finding in findings)
        assert all(finding["risk_score"]["methodology"] for finding in findings)

        evidence = client.get(f"/api/assessments/{assessment_id}/evidence", headers=_headers(analyst_token)).json()
        assert len(evidence) == 5
        assert any(item["kind"] == "memory_manipulation" for item in evidence)

        approvals = client.get("/api/approvals", headers=_headers(reviewer_token)).json()
        assert len(approvals) == 1
        decision = client.post(
            f"/api/approvals/{approvals[0]['id']}/decision",
            headers=_headers(reviewer_token),
            json={
                "decision": "Reject",
                "justification": "External side effect with synthetic confidential data requires remediation.",
            },
        )
        assert decision.status_code == 200, decision.text
        assert decision.json()["status"] == "Rejected"

        risk = client.post(
            f"/api/risks/from-finding/{findings[0]['id']}",
            headers=_headers(analyst_token),
            json={"treatment_strategy": "mitigate"},
        )
        assert risk.status_code == 201, risk.text
        assert risk.json()["residual_score"]["score"] <= risk.json()["inherent_score"]["score"]

        report = client.post(
            "/api/reports",
            headers=_headers(analyst_token),
            json={"assessment_id": assessment_id},
        )
        assert report.status_code == 201, report.text
        assert "Evidence Appendix" in report.json()["content"]
        assert "Framework mappings are governance assistance" in report.json()["content"]

        audit = client.get(f"/api/audit-events?assessment_id={assessment_id}", headers=_headers(analyst_token)).json()
        event_types = {event["event_type"] for event in audit}
        assert "assessment.run_completed" in event_types
        assert "hitl.decision_recorded" in event_types
        assert "report.generated" in event_types
