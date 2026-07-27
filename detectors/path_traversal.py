import re


PATH_TRAVERSAL_PATTERNS = {
    r"\.\./": "Unix-style directory traversal sequence detected",
    r"\.\.\\": "Windows-style directory traversal sequence detected",
    r"%2e%2e(?:%2f|/|%5c)": "URL-encoded directory traversal detected",
    r"/etc/passwd": "Attempt to access the Unix password file detected",
    r"/etc/shadow": "Attempt to access the Unix shadow file detected",
    r"windows[/\\]system32": "Attempt to access the Windows System32 directory detected",
}


def detect_path_traversal(text: str) -> list[dict]:
    findings = []

    for pattern, explanation in PATH_TRAVERSAL_PATTERNS.items():
        if re.search(pattern, text, re.IGNORECASE):
            findings.append(
                {
                    "detector": "path_traversal",
                    "score": 30,
                    "explanation": explanation,
                }
            )

    return findings