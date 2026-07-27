from typing import Any 

from pydantic import BaseModel, Field 

class APIRequest(BaseModel):
    timestamp: str | None = None
    sourceIp: str | None = None
    destinationHost: str | None = None
    method: str
    path: str
    query: dict[str, Any] = Field(default_factory=dict)
    headers: dict[str, Any] = Field(default_factory=dict)
    body: Any = None