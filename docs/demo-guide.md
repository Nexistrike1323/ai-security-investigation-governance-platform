# Demo Guide

## Start

```powershell
cd backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

```powershell
cd frontend
npm install
npm run dev
```

For the production-preview path:

```powershell
npm run build
npm run preview -- --host 127.0.0.1 --port 4173
```

## Scenario

1. Sign in as `analyst@example.com`.
2. Review `FinSight Research Assistant`.
3. Run `Q3 AI Security and Governance Assessment`.
4. Inspect evidence for prompt injection, poisoned retrieval, memory manipulation, sensitive data exposure, and high-risk tool use.
5. Open HITL Queue and inspect the mock email request.
6. Sign in as `reviewer@example.com`.
7. Reject or approve with justification.
8. Convert a finding to a risk-register entry.
9. Review framework mappings and audit events.
10. Generate the Markdown report.

## Interview Talking Points

- Why deterministic providers are useful for reproducible security demos.
- How evidence enables investigation from test input to finding to governance action.
- Why HITL is only meaningful when it has decision context and audit records.
- Why mappings are decision support, not compliance claims.

