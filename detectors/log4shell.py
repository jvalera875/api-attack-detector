import re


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


def detect_log4shell(text: str) -> list[dict]:
    findings = []

    for pattern, rule_data in LOG4SHELL_PATTERNS.items():
        score, explanation = rule_data

        if re.search(pattern, text, re.IGNORECASE):
            findings.append(
                {
                    "detector": "log4shell",
                    "score": score,
                    "explanation": explanation,
                }
            )

    return findings