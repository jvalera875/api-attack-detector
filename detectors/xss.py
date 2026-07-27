import re


XSS_PATTERNS = {
    r"<\s*script\b": "Script tag detected",
    r"javascript\s*:": "JavaScript URI scheme detected",
    r"\bonerror\s*=": "HTML onerror event handler detected",
    r"\bonload\s*=": "HTML onload event handler detected",
    r"<\s*iframe\b": "Iframe tag detected",
    r"<\s*svg\b[^>]*\bonload\s*=": "SVG element with onload handler detected",
}


def detect_xss(text: str) -> list[dict]:
    findings = []

    for pattern, explanation in XSS_PATTERNS.items():
        if re.search(pattern, text, re.IGNORECASE):
            findings.append(
                {
                    "detector": "xss",
                    "score": 30,
                    "explanation": explanation,
                }
            )

    return findings