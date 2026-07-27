import re


# Common Cross-Site Scripting (XSS) patterns used to inject
# malicious JavaScript into web pages.
# Each pattern maps to an explanation that will be returned
# if the pattern is detected.
XSS_PATTERNS = {
    r"<\s*script\b": "Script tag detected",
    r"javascript\s*:": "JavaScript URI scheme detected",
    r"\bonerror\s*=": "HTML onerror event handler detected",
    r"\bonload\s*=": "HTML onload event handler detected",
    r"<\s*iframe\b": "Iframe tag detected",
    r"<\s*svg\b[^>]*\bonload\s*=": "SVG element with onload handler detected",
}


# Searches the request text for common XSS attack patterns.
# Returns a list of findings so multiple XSS techniques can
# be reported in a single request.
def detect_xss(text: str) -> list[dict]:
    findings = []

    # Check every XSS pattern against the request text.
    for pattern, explanation in XSS_PATTERNS.items():

        # Perform a case-insensitive regex search.
        if re.search(pattern, text, re.IGNORECASE):
            findings.append(
                {
                    "detector": "xss",
                    "score": 30,
                    "explanation": explanation,
                }
            )

    return findings