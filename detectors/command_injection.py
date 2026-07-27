import re


COMMAND_INJECTION_PATTERNS = {
    r"(?:;|&&|\|\|)\s*(?:whoami|id|uname|cat|ls|pwd)\b":
        "Shell separator followed by a Unix command detected",

    r"(?:;|&&|\|\|)\s*(?:curl|wget)\b":
        "Shell separator followed by a download command detected",

    r"(?:;|&&|\|\|)\s*(?:bash|sh|zsh)\b":
        "Shell separator followed by a shell interpreter detected",

    r"(?:;|&&|\|\|)\s*(?:powershell|cmd\.exe)\b":
        "Shell separator followed by a Windows command interpreter detected",

    r"\$\([^)]*\)":
        "Shell command substitution using $() detected",

    r"`[^`]+`":
        "Shell command substitution using backticks detected",
}


def detect_command_injection(text: str) -> list[dict]:
    findings = []

    for pattern, explanation in COMMAND_INJECTION_PATTERNS.items():
        if re.search(pattern, text, re.IGNORECASE):
            findings.append(
                {
                    "detector": "command_injection",
                    "score": 35,
                    "explanation": explanation,
                }
            )

    return findings