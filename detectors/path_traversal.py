import re


# Common path traversal patterns used to access files and directories
# outside the intended application directory.
# Each pattern maps to an explanation that will be returned
# if a traversal attempt is detected.
PATH_TRAVERSAL_PATTERNS = {
    r"\.\./": "Unix-style directory traversal sequence detected",
    r"\.\.\\": "Windows-style directory traversal sequence detected",
    r"%2e%2e(?:%2f|/|%5c)": "URL-encoded directory traversal detected",
    r"/etc/passwd": "Attempt to access the Unix password file detected",
    r"/etc/shadow": "Attempt to access the Unix shadow file detected",
    r"windows[/\\]system32": "Attempt to access the Windows System32 directory detected",
}


# Searches the request text for common path traversal attack patterns.
# Returns a list of findings so multiple traversal indicators
# can be reported in a single request.
def detect_path_traversal(text: str) -> list[dict]:
    findings = []

    # Check every path traversal pattern against the request text.
    for pattern, explanation in PATH_TRAVERSAL_PATTERNS.items():

        # Perform a case-insensitive regex search.
        if re.search(pattern, text, re.IGNORECASE):
            findings.append(
                {
                    "detector": "path_traversal",
                    "score": 30,
                    "explanation": explanation,
                }
            )

    return findings