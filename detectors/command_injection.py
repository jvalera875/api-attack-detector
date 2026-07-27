import re


# Common command injection patterns used to execute operating system
# commands through vulnerable applications.
# Each pattern maps to an explanation that will be returned
# if a command injection attempt is detected.
COMMAND_INJECTION_PATTERNS = {

    # Detect shell separators followed by common Unix commands.
    r"(?:;|&&|\|\|)\s*(?:whoami|id|uname|cat|ls|pwd)\b":
        "Shell separator followed by a Unix command detected",

    # Detect shell separators followed by download utilities.
    r"(?:;|&&|\|\|)\s*(?:curl|wget)\b":
        "Shell separator followed by a download command detected",

    # Detect attempts to launch a shell interpreter.
    r"(?:;|&&|\|\|)\s*(?:bash|sh|zsh)\b":
        "Shell separator followed by a shell interpreter detected",

    # Detect Windows command interpreters.
    r"(?:;|&&|\|\|)\s*(?:powershell|cmd\.exe)\b":
        "Shell separator followed by a Windows command interpreter detected",

    # Detect shell command substitution using $().
    r"\$\([^)]*\)":
        "Shell command substitution using $() detected",

    # Detect shell command substitution using backticks.
    r"`[^`]+`":
        "Shell command substitution using backticks detected",
}


# Searches the request text for common command injection patterns.
# Returns a list of findings so multiple command injection
# techniques can be reported in a single request.
def detect_command_injection(text: str) -> list[dict]:
    findings = []

    # Check every command injection pattern against the request text.
    for pattern, explanation in COMMAND_INJECTION_PATTERNS.items():

        # Perform a case-insensitive regex search.
        if re.search(pattern, text, re.IGNORECASE):
            findings.append(
                {
                    "detector": "command_injection",
                    "score": 35,
                    "explanation": explanation,
                }
            )

    return findings