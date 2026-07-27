import re


# Common SQL injection patterns that attackers often use to
# manipulate database queries.
# Each pattern maps to a human-readable explanation that will
# be returned in the API response if detected.
SQL_INJECTION_PATTERNS = {
    r"\bor\s+1\s*=\s*1\b": "Boolean SQL condition detected",
    r"\bunion\s+select\b": "UNION SELECT sequence detected",
    r"\bselect\b.+\bfrom\b": "SELECT/FROM SQL structure detected",
    r"\bdrop\s+table\b": "DROP TABLE sequence detected",
    r"\binsert\s+into\b": "INSERT INTO sequence detected",
    r"\bupdate\b.+\bset\b": "UPDATE/SET SQL structure detected",
    r"--": "SQL comment marker detected",
    r"/\*.*?\*/": "Block-style SQL comment detected",
}


# Searches the request text for SQL injection indicators.
# Returns a list of findings so multiple SQL injection
# techniques can be reported in a single request.
def detect_sql_injection(text: str) -> list[dict]:
    findings = []

    # Check every SQL injection pattern against the request text.
    for pattern, explanation in SQL_INJECTION_PATTERNS.items():

        # Perform a case-insensitive regex search.
        if re.search(pattern, text, re.IGNORECASE):
            findings.append(
                {
                    "detector": "sql_injection",
                    "score": 30,
                    "explanation": explanation,
                }
            )

    return findings