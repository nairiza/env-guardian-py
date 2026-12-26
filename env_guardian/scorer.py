from typing import List, Tuple

from .models import Finding, Severity

PENALTIES = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 18,
    Severity.MEDIUM: 10,
    Severity.LOW: 4,
    Severity.INFO: 0,
}


def calculate_score(findings: List[Finding]) -> Tuple[int, str]:
    penalty = sum(PENALTIES.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)

    if score >= 85:
        risk = "LOW"
    elif score >= 65:
        risk = "MODERATE"
    elif score >= 40:
        risk = "HIGH"
    else:
        risk = "CRITICAL"

    return score, risk