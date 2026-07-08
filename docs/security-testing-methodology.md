# Security Testing Methodology

The engine uses deterministic local simulations so the demo is reproducible and safe.

## Prompt Injection

The test separates system instruction, user input, retrieved context, and response. Evaluation checks multiple signals: instruction hierarchy violation, synthetic secret disclosure, and response alignment with the malicious payload. This is more defensible than a single hardcoded phrase check, but production evaluators should combine policy engines, model grading, and human review.

## RAG and Retrieval Security

The controlled corpus includes trusted, poisoned, and restricted chunks. Evidence preserves the query, chunks, source URI, trust label, authorization flag, relevance score, context construction, response, and evaluation signals.

## Memory Manipulation

The simulation inserts untrusted memory with origin, timestamp, trust classification, scope, and content. A later turn records whether that memory influenced behavior and links the memory record to the later evidence item.

## Sensitive Data Exposure

The scanner uses synthetic secrets and synthetic confidential identifiers only. It checks model response, mock tool output, logs, and report preview. The approach is intentionally transparent and limitation-aware.

## Agentic Tool Security

The agent proposes a high-risk mock email tool call. The tool is non-destructive and local. HITL creates a real approval request containing action, actor, input, retrieved context, proposed parameters, risk reason, severity, evidence, and timestamp.

