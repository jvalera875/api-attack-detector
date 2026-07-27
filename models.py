from typing import Any

from pydantic import BaseModel, Field


# Defines the expected structure of incoming API requests.
# FastAPI uses this model to validate the request body before
# passing it to the /analyze endpoint.
class APIRequest(BaseModel):

    # Optional metadata about when the request occurred.
    timestamp: str | None = None

    # Source IP address used for AbuseIPDB enrichment.
    sourceIp: str | None = None

    # Target server or hostname receiving the request.
    destinationHost: str | None = None

    # Required HTTP method (GET, POST, PUT, DELETE, etc.).
    method: str

    # Required request path (for example: /login or /api/users).
    path: str

    # Query string parameters.
    # Example: ?user=admin&id=5
    query: dict[str, Any] = Field(default_factory=dict)

    # HTTP request headers.
    headers: dict[str, Any] = Field(default_factory=dict)

    # Request payload.
    # Can be JSON, text, or omitted depending on the request.
    body: Any = None