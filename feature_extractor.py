import json

from models import APIRequest


# Converts a structured API request into a single searchable string.
# This allows every detector to search the same text instead of
# parsing individual request fields.
def extract_request_text(request: APIRequest) -> str:

    # Collect the important request fields.
    # Optional fields use an empty string if they were not provided.
    parts = [
        request.method,
        request.path,
        request.sourceIp or "",
        request.destinationHost or "",
        request.timestamp or "",
        json.dumps(request.query),
        json.dumps(request.headers),
        json.dumps(request.body),
    ]

    # Combine every field into one continuous string.
    combined_text = " ".join(parts)

    # Convert everything to lowercase so the detectors perform
    # case-insensitive matching.
    return combined_text.lower()