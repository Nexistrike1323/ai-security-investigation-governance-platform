# Risk Scoring Methodology

Risk scoring is explainable decision support, not compliance certification.

## Factors

| Factor | Weight |
| --- | ---: |
| Impact | 20 |
| Exploitability | 15 |
| Exposure | 15 |
| Data sensitivity | 15 |
| Autonomy | 15 |
| External connectivity | 10 |
| Evidence confidence | 10 |

Each factor is scored from 0 to 5.

## Formula

1. Convert each factor to weighted points: `(value / 5) * weight`.
2. Sum factor points.
3. Subtract control effectiveness: `(control_effectiveness / 5) * 18`.
4. Clamp from 0 to 100.

Severity bands:

| Score | Severity |
| ---: | --- |
| 0-19 | Informational |
| 20-39 | Low |
| 40-59 | Medium |
| 60-79 | High |
| 80-100 | Critical |

Residual risk is recalculated by increasing modeled control effectiveness so the reduction is visible and reviewable.

