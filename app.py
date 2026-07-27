from fastapi import FastAPI

# Import each detection function so the request can be checked
# for several common web attack techniques.
from detectors.command_injection import detect_command_injection
from detectors.log4shell import detect_log4shell
from detectors.path_traversal import detect_path_traversal
from detectors.sql_injection import detect_sql_injection
from detectors.suspicious_headers import detect_suspicious_headers
from detectors.xss import detect_xss

# Import helper functions for IP reputation, request processing,
# request validation, and risk calculation.
from enrichment.abuseipdb import enrich_ip
from feature_extractor import extract_request_text
from models import APIRequest
from scoring import calculate_risk


# Create the FastAPI application object.
# The title, description, and version appear in the Swagger documentation.
app = FastAPI(
    title="API Attack Detector",
    description="Analyzes API requests for potentially malicious activity.",
    version="1.0.0",
)


# Basic health-check endpoint used to confirm that the API is running.
@app.get("/")
def home():
    return {
        "message": "API Detector is up and running!"
    }


# Main analysis endpoint.
# FastAPI validates the incoming JSON against the APIRequest model
# before passing the resulting object into this function.
@app.post("/analyze")
def analyze_request(request: APIRequest):
    # Combine the important parts of the request into one lowercase string
    # so the text-based detectors can inspect the full request context.
    request_text = extract_request_text(request)

    # Each detector returns zero or more finding dictionaries.
    # All findings are collected here before calculating the final risk score.
    findings = []

    findings.extend(detect_log4shell(request_text))
    findings.extend(detect_sql_injection(request_text))
    findings.extend(detect_xss(request_text))
    findings.extend(detect_path_traversal(request_text))
    findings.extend(detect_command_injection(request_text))

    # The suspicious-header detector receives the original headers dictionary
    # because it checks specific HTTP header values such as User-Agent.
    findings.extend(detect_suspicious_headers(request.headers))

    # Enrich the source IP with AbuseIPDB reputation data.
    # Invalid, private, or missing IP addresses return available=False.
    ip_reputation = enrich_ip(request.sourceIp)

    # Only add IP reputation points when enrichment completed successfully.
    if ip_reputation.get("available"):
        abuse_score = ip_reputation.get("abuseConfidenceScore", 0)

        # A very high AbuseIPDB confidence score is treated as a stronger signal.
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

        # A moderately elevated score adds fewer risk points.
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

    # Combine the detector scores and determine the final verdict.
    result = calculate_risk(findings)

    # Return a consistent JSON response containing the classification,
    # supporting signals, and AbuseIPDB enrichment details.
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