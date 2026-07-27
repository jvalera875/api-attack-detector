import re


# Common Log4Shell (CVE-2021-44228) attack patterns.
# Each entry contains:
#   1. The risk score assigned to the pattern.
#   2. A human-readable explanation returned in the API response.
LOG4SHELL_PATTERNS = {
    r"\$\{\s*jndi\s*:": (
        60,
        "Log4j-style JNDI lookup expression detected",
    ),
    r"jndi\s*:\s*(?:ldap|ldaps|rmi|dns|iiop)\s*://": (
        25,
        "JNDI lookup using a remote protocol detected",
    ),
    r"\$\{[^}]*lower\s*:": (
        20,
        "Possible Log4j lookup obfuscation using lower detected",
    ),
    r"\$\{[^}]*upper\s*:": (
        20,
        "Possible Log4j lookup obfuscation using upper detected",
    ),
    r"\$\{[^}]*::-": (
        20,
        "Possible Log4j character-substitution obfuscation detected",
    ),
}


# Searches the request text for Log4Shell exploitation attempts.
# Returns a list of findings so multiple Log4Shell indicators
# can be reported in a single request.
def detect_log4shell(text: str) -> list[dict]:
    findings = []

    # Check every Log4Shell pattern against the request text.
    for pattern, rule_data in LOG4SHELL_PATTERNS.items():

        # Each rule contains both a severity score and an explanation.
        score, explanation = rule_data

        # Perform a case-insensitive regex search.
        if re.search(pattern, text, re.IGNORECASE):
            findings.append(
                {
                    "detector": "log4shell",
                    "score": score,
                    "explanation": explanation,
                }
            )

    return findings