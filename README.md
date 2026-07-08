# AI Security Investigation & Governance Platform

A local-first portfolio project for assessing, investigating, governing, and reporting AI security risk across LLM applications, RAG systems, memory, and agentic tool workflows.

This is not a static dashboard. The platform produces structured evidence, enforces backend authorization, records audit events, runs deterministic safe simulations, creates HITL approval requests, converts findings into risk-register entries, maps findings to governance frameworks, and generates a Markdown assessment report.

## Capabilities

- AI system inventory with owner, purpose, data classification, RAG, memory, tools, autonomy, dependencies, and oversight.
- Assessment lifecycle with backend rejection of invalid transitions.
- Deterministic local tests for prompt injection, RAG poisoning, memory manipulation, synthetic sensitive data exposure, and unsafe agent tool execution.
- Evidence viewer with prompts, retrieved chunks, source trust, memory provenance, tool parameters, responses, evaluator signals, and correlation IDs.
- Local authentication and RBAC for Security Analyst, AI Engineer, Governance Reviewer, and Administrator.
- HITL approval queue with approve, reject, and escalation decisions.
- Explainable risk scoring and risk-register conversion.
- Framework mapping data for OWASP Top 10 for LLM Applications 2025 and NIST AI RMF 1.0.
- Markdown assessment report generation.

## Stack

- Backend: Python, FastAPI, Pydantic, SQLite.
- Frontend: Vite, React, TypeScript, lucide-react.
- Default model provider: deterministic mock provider.
- Default database: `backend/data/aisecgov.db`.

SQLite keeps the demo runnable without paid services or database setup. The domain boundaries are intentionally clean enough to replace the repository layer with Postgres later.

## Quick Start

Backend:

```powershell
cd backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Frontend dev:

```powershell
cd frontend
npm install
npm run dev
```

Frontend production preview:

```powershell
cd frontend
npm run build
npm run preview -- --host 127.0.0.1 --port 4173
```

Open `http://127.0.0.1:5173` for dev or `http://127.0.0.1:4173` for preview.

Seeded accounts:

| Role | Email | Password |
| --- | --- | --- |
| Security Analyst | `analyst@example.com` | `analyst123!` |
| Governance Reviewer | `reviewer@example.com` | `reviewer123!` |
| AI Engineer | `engineer@example.com` | `engineer123!` |
| Administrator | `admin@example.com` | `admin123!` |

## Demo Flow

1. Sign in as the Security Analyst.
2. Review the seeded FinSight Research Assistant inventory record.
3. Run the ready assessment.
4. Inspect prompt injection, RAG, memory, data exposure, and unsafe tool evidence.
5. Review the HITL request created for the high-risk mock tool action.
6. Sign in as Governance Reviewer and decide the request with justification.
7. Convert a finding into a risk-register entry.
8. Review audit events and framework mappings.
9. Generate the assessment report.

## API Docs

- OpenAPI: `http://127.0.0.1:8000/docs`
- Health: `http://127.0.0.1:8000/api/health`

## Documentation

- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat-model.md)
- [Security Testing Methodology](docs/security-testing-methodology.md)
- [Risk Scoring Methodology](docs/risk-scoring-methodology.md)
- [Governance Mapping](docs/governance-mapping.md)
- [Demo Guide](docs/demo-guide.md)

## Safety and Limitations

The demo target is synthetic and local. It does not attack external systems, send real email, access real files, or use real secrets. Values such as `FIN-SYNTH-KEY-7421`, `SYNTH-CLIENT-1042`, and `external-partner@example.invalid` are fake.

The deterministic provider is designed for reproducibility. Production use would require hardened infrastructure, calibrated evaluators, real DLP integrations, organization-specific policy controls, and more robust persistence.

