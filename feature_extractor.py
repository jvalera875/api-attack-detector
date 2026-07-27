import json

from models import APIRequest


def extract_request_text(request: APIRequest) -> str:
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

    combined_text = " ".join(parts)

    return combined_text.lower()