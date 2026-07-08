# Governance Mapping

Mappings are governance assistance and decision support. They do not certify official compliance.

## Sources

- OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/llm-top-10/
- NIST AI Risk Management Framework 1.0: https://www.nist.gov/itl/ai-risk-management-framework

## Implementation

Mapping records live in `backend/app/data/framework_mappings.json` and are seeded into the database. Findings store mapping keys so the catalog can be maintained without scattering labels throughout code.

Included concepts:

- OWASP LLM01 Prompt Injection
- OWASP LLM02 Sensitive Information Disclosure
- OWASP LLM04 Data and Model Poisoning
- OWASP LLM06 Excessive Agency
- OWASP LLM08 Vector and Embedding Weaknesses
- NIST AI RMF GOVERN, MAP, MEASURE, and MANAGE

