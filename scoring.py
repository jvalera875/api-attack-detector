# Calculates the total risk score from all detector findings
# and converts that score into a final verdict and confidence value.
def calculate_risk(findings: list[dict]) -> dict:
    # Add the score from every finding returned by the detectors.
    risk_score = sum(finding["score"] for finding in findings)

    # Prevent the total score from exceeding the maximum value of 100.
    risk_score = min(risk_score, 100)

    # Classify the request based on the final score.
    if risk_score >= 60:
        verdict = "Malicious"
    elif risk_score >= 30:
        verdict = "Suspicious"
    else:
        verdict = "Benign"

    # Convert the 0–100 risk score into a 0.0–1.0 confidence value.
    confidence = risk_score / 100

    # Return a consistent result for the API response.
    return {
        "riskScore": risk_score,
        "verdict": verdict,
        "confidence": confidence,
    }