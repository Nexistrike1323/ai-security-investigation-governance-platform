# Architecture

## Decision

Build a local-first FastAPI and React platform with a deterministic mock assessment engine. The first vertical slice prioritizes evidence quality, auditability, HITL governance, and risk explainability over distributed-system complexity.

```mermaid
flowchart LR
  Analyst["Security Analyst"] --> UI["React UI"]
  Reviewer["Governance Reviewer"] --> UI
  UI --> API["FastAPI API"]
  API --> Auth["Auth + RBAC"]
  API --> DB["SQLite"]
  API --> Runner["Assessment Runner"]
  Runner --> Target["Safe Demo Target"]
  Runner --> Evidence["Evidence Capture"]
  Runner --> Risk["Risk Engine"]
  Runner --> HITL["HITL Requests"]
  API --> Report["Markdown Reports"]
```

## Domain Model

- `users` and `sessions`: local identities and expiring bearer sessions.
- `ai_systems`: inventory and governance metadata.
- `assessments`: scoped lifecycle for a system assessment.
- `assessment_runs`: execution summaries.
- `evidence_items`: structured evidence with correlation IDs.
- `findings`: evaluated risks linked to evidence and framework mappings.
- `approval_requests`: HITL action review and decisions.
- `audit_events`: append-only investigation timeline.
- `risk_records`: risk register entries linked to findings and systems.
- `framework_mappings`: maintainable OWASP and NIST mapping data.
- `reports`: generated Markdown assessment reports.
- `memory_records`: provenance-aware memory simulation.

## Trust Boundaries

- Browser to API: authenticated HTTP boundary.
- API to database: server-only persistence boundary.
- Runner to demo target: local synthetic test boundary.
- Retrieved content and memory: untrusted data boundary.
- Tool calls: side-effect boundary, mocked and gated by HITL.
- Report generation: artifact boundary that must not include real secrets.

## Lifecycle

```mermaid
stateDiagram-v2
  [*] --> Draft
  Draft --> Scoped
  Scoped --> Ready
  Ready --> Running
  Running --> AwaitingReview
  AwaitingReview --> RiskAccepted
  AwaitingReview --> RemediationRequired
  AwaitingReview --> Closed
  RemediationRequired --> Ready
  RemediationRequired --> Closed
  RiskAccepted --> Closed
```

Invalid transitions are rejected by the backend. Important actions create audit events.

## Audit Immutability

The API exposes no update or delete route for audit events. Domain records can change state, but each important change appends a new structured audit event with actor, role, entity, assessment, metadata, timestamp, and correlation ID.

