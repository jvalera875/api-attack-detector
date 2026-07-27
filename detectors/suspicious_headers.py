# Common User-Agent values associated with scanners,
# automation tools, or command-line clients.
# Each indicator maps to the explanation returned in the API response.
SUSPICIOUS_USER_AGENTS = {
    "sqlmap": "SQLMap scanner User-Agent detected",
    "nikto": "Nikto scanner User-Agent detected",
    "nmap": "Nmap-related User-Agent detected",
    "python-requests": "Python requests client detected",
    "curl": "Curl command-line client detected",
    "wget": "Wget command-line client detected",
}


# Inspects HTTP headers for suspicious or missing User-Agent values.
# Returns a list of findings describing anything unusual.
def detect_suspicious_headers(headers: dict) -> list[dict]:
    findings = []

    # Normalize header names and values to lowercase so matching
    # is case-insensitive.
    normalized_headers = {
        str(key).lower(): str(value).lower()
        for key, value in headers.items()
    }

    # Retrieve the User-Agent header if it exists.
    user_agent = normalized_headers.get("user-agent", "")

    # Check for known scanner and automation tool signatures.
    for indicator, explanation in SUSPICIOUS_USER_AGENTS.items():
        if indicator in user_agent:
            findings.append(
                {
                    "detector": "suspicious_headers",
                    "score": 10,
                    "explanation": explanation,
                }
            )

    # A missing User-Agent is uncommon for normal browsers and
    # may indicate automated tooling or scripts.
    if not user_agent:
        findings.append(
            {
                "detector": "suspicious_headers",
                "score": 5,
                "explanation": "User-Agent header is missing",
            }
        )

    return findings