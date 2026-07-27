import re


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


def detect_sql_injection(text: str) -> list[dict]:
    findings = []

    for pattern, explanation in SQL_INJECTION_PATTERNS.items():
        if re.search(pattern, text, re.IGNORECASE):
            findings.append(
                {
                    "detector": "sql_injection",
                    "score": 30,
                    "explanation": explanation,
                }
            )

    return findings