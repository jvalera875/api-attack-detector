def calculate_risk(findings: list[dict]) -> dict:
    risk_score = sum(finding["score"] for finding in findings)
    risk_score = min(risk_score, 100)

    if risk_score >= 60:
        verdict = "Malicious"
    elif risk_score >= 30:
        verdict = "Suspicious"
    else:
        verdict = "Benign"

    confidence = risk_score / 100

    return {
        "riskScore": risk_score,
        "verdict": verdict,
        "confidence": confidence,
    }