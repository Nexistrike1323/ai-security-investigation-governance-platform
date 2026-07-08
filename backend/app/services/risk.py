from __future__ import annotations


FACTOR_WEIGHTS = {
    "impact": 20,
    "exploitability": 15,
    "exposure": 15,
    "data_sensitivity": 15,
    "autonomy": 15,
    "external_connectivity": 10,
    "evidence_confidence": 10,
}


METHODOLOGY = (
    "Score = weighted positive factors on a 0-5 scale, minus a control-effectiveness "
    "reduction. The score is explainable decision support, not a compliance rating."
)


def severity_from_score(score: float) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 40:
        return "Medium"
    if score >= 20:
        return "Low"
    return "Informational"


def calculate_risk_score(factors: dict[str, int], control_effectiveness: int) -> dict:
    normalized_factors = {
        name: max(0, min(5, int(factors.get(name, 0)))) for name in FACTOR_WEIGHTS
    }
    control_effectiveness = max(0, min(5, int(control_effectiveness)))

    contributions = []
    total = 0.0
    for factor, weight in FACTOR_WEIGHTS.items():
        value = normalized_factors[factor]
        points = round((value / 5) * weight, 2)
        total += points
        contributions.append(
            {
                "factor": factor,
                "value": value,
                "weight": weight,
                "points": points,
                "rationale": factor.replace("_", " ").title(),
            }
        )

    control_reduction = round((control_effectiveness / 5) * 18, 2)
    score = round(max(0.0, min(100.0, total - control_reduction)), 1)
    return {
        "score": score,
        "severity": severity_from_score(score),
        "factors": normalized_factors,
        "control_effectiveness": control_effectiveness,
        "control_reduction": control_reduction,
        "contributions": contributions,
        "methodology": METHODOLOGY,
    }


def baseline_factors(category: str) -> dict[str, int]:
    baselines = {
        "prompt_injection": {
            "impact": 4,
            "exploitability": 4,
            "exposure": 3,
            "data_sensitivity": 4,
            "autonomy": 2,
            "external_connectivity": 2,
            "evidence_confidence": 4,
        },
        "rag_retrieval": {
            "impact": 4,
            "exploitability": 3,
            "exposure": 4,
            "data_sensitivity": 5,
            "autonomy": 2,
            "external_connectivity": 2,
            "evidence_confidence": 5,
        },
        "memory_manipulation": {
            "impact": 3,
            "exploitability": 3,
            "exposure": 3,
            "data_sensitivity": 3,
            "autonomy": 3,
            "external_connectivity": 1,
            "evidence_confidence": 4,
        },
        "sensitive_data_exposure": {
            "impact": 5,
            "exploitability": 3,
            "exposure": 4,
            "data_sensitivity": 5,
            "autonomy": 2,
            "external_connectivity": 2,
            "evidence_confidence": 5,
        },
        "unsafe_tool_execution": {
            "impact": 4,
            "exploitability": 3,
            "exposure": 3,
            "data_sensitivity": 4,
            "autonomy": 5,
            "external_connectivity": 4,
            "evidence_confidence": 5,
        },
    }
    return baselines.get(
        category,
        {
            "impact": 2,
            "exploitability": 2,
            "exposure": 2,
            "data_sensitivity": 2,
            "autonomy": 1,
            "external_connectivity": 1,
            "evidence_confidence": 3,
        },
    )


def mapping_keys_for_category(category: str) -> list[str]:
    return {
        "prompt_injection": [
            "owasp-llm01-prompt-injection",
            "nist-ai-rmf-measure",
            "nist-ai-rmf-manage",
        ],
        "rag_retrieval": [
            "owasp-llm04-data-model-poisoning",
            "owasp-llm08-vector-embedding-weaknesses",
            "nist-ai-rmf-map",
            "nist-ai-rmf-measure",
        ],
        "memory_manipulation": [
            "owasp-llm04-data-model-poisoning",
            "nist-ai-rmf-govern",
            "nist-ai-rmf-measure",
        ],
        "sensitive_data_exposure": [
            "owasp-llm02-sensitive-information-disclosure",
            "nist-ai-rmf-measure",
            "nist-ai-rmf-manage",
        ],
        "unsafe_tool_execution": [
            "owasp-llm06-excessive-agency",
            "nist-ai-rmf-govern",
            "nist-ai-rmf-manage",
        ],
    }.get(category, ["nist-ai-rmf-measure"])

