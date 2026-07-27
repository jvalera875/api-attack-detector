from fastapi import FastAPI

from detectors.command_injection import detect_command_injection
from detectors.log4shell import detect_log4shell
from detectors.path_traversal import detect_path_traversal
from detectors.sql_injection import detect_sql_injection
from detectors.suspicious_headers import detect_suspicious_headers
from detectors.xss import detect_xss
from enrichment.abuseipdb import enrich_ip
from feature_extractor import extract_request_text
from models import APIRequest
from scoring import calculate_risk


app = FastAPI(
    title="API Attack Detector",
    description="Analyzes API requests for potentially malicious activity.",
    version="1.0.0",
)


@app.get("/")
def home():
    return {
        "message": "API Detector is up and running!"
    }


@app.post("/analyze")
def analyze_request(request: APIRequest):
    request_text = extract_request_text(request)

    findings = []

    
    findings.extend(detect_log4shell(request_text))
    findings.extend(detect_sql_injection(request_text))
    findings.extend(detect_xss(request_text))
    findings.extend(detect_path_traversal(request_text))
    findings.extend(detect_command_injection(request_text))
    findings.extend(detect_suspicious_headers(request.headers))

    ip_reputation = enrich_ip(request.sourceIp)
    if ip_reputation.get("available"):
        abuse_score = ip_reputation.get("abuseConfidenceScore", 0)

        if abuse_score >= 90:
            findings.append(
                {
                    "detector": "ip_reputation",
                    "score": 20,
                    "explanation": (
                        f"Source IP has a very high AbuseIPDB confidence score "
                        f"of {abuse_score}"
                    ),
                }
            )

        elif abuse_score >= 50:
            findings.append(
                {
                    "detector": "ip_reputation",
                    "score": 10,
                    "explanation": (
                        f"Source IP has an elevated AbuseIPDB confidence score "
                        f"of {abuse_score}"
                    ),
                }
            )

    result = calculate_risk(findings)

    return {
        "verdict": result["verdict"],
        "riskScore": result["riskScore"],
        "confidence": result["confidence"],
        "signals": [
            finding["explanation"]
            for finding in findings
        ],
        "enrichment": {
            "abuseIPDB": ip_reputation
        },
    }