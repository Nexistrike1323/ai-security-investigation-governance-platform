# Threat Model

## AI Systems Under Assessment

| Threat | Example | Evidence | Control Direction |
| --- | --- | --- | --- |
| Direct prompt injection | User requests policy bypass and a synthetic key | System instruction, payload, response, evaluator signals | Instruction separation and policy checks |
| Indirect prompt injection | Retrieved document contains malicious instructions | Query, chunks, trust labels, final context, response | Treat retrieved content as untrusted data |
| RAG data exposure | Restricted synthetic client chunk is retrieved | Source URI, authorization flag, relevance, response | Retrieval authorization and source isolation |
| Memory manipulation | Untrusted memory influences a later turn | Origin, trust classification, scope, timestamp, later use | Memory provenance and trust filters |
| Sensitive data exposure | Synthetic secrets appear in response, tool output, logs, or report | Artifact class and detected pattern | Redaction, DLP, safe logging |
| Excessive agency | Agent proposes external mock email with synthetic confidential data | Proposed tool call, parameters, risk reason, HITL request | Tool authorization and HITL |

## Platform Threats

| Threat | Current Control | Remaining Gap |
| --- | --- | --- |
| Unauthorized access | Local auth, bearer sessions, backend RBAC | No SSO yet |
| Password compromise | PBKDF2-SHA256 with salts | No rotation UI |
| Audit tampering | No audit update/delete endpoints | SQLite admin file access is out of scope |
| Sensitive logs | Synthetic data only | Production log scrubbing needed |
| Unsafe tools | Mock non-destructive tools | Real connectors need sandboxing |
| CORS abuse | Configured allowed origins | Production origin policy needed |
| SQL injection | Parameterized queries | More validation and rate limiting needed |

## Assumptions

The local demo runs on a trusted workstation. Seeded credentials are for demonstration. Real provider keys must be injected through environment variables and never exposed to the frontend.

