SUSPICIOUS_USER_AGENTS = {
    "sqlmap": "SQLMap scanner User-Agent detected",
    "nikto": "Nikto scanner User-Agent detected",
    "nmap": "Nmap-related User-Agent detected",
    "python-requests": "Python requests client detected",
    "curl": "Curl command-line client detected",
    "wget": "Wget command-line client detected",
}


def detect_suspicious_headers(headers: dict) -> list[dict]:
    findings = []

    normalized_headers = {
        str(key).lower(): str(value).lower()
        for key, value in headers.items()
    }

    user_agent = normalized_headers.get("user-agent", "")

    for indicator, explanation in SUSPICIOUS_USER_AGENTS.items():
        if indicator in user_agent:
            findings.append(
                {
                    "detector": "suspicious_headers",
                    "score": 10,
                    "explanation": explanation,
                }
            )

    if not user_agent:
        findings.append(
            {
                "detector": "suspicious_headers",
                "score": 5,
                "explanation": "User-Agent header is missing",
            }
        )

    return findings