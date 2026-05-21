from pydantic import BaseModel, Field
from typing import Any, Dict, List

class UserContext(BaseModel):
    """User context information for multi-user test scenarios."""
    email: str
    token: str
    user_id: int = 0
    role: str = "ROLE_USER"
    available_credit: float = 0
    vehicle_uuid: str = ""

class Endpoint(BaseModel):
    path: str
    full_url: str
    method: str
    summary: str
    parameters: Dict[str, Any]
    tags: List[str]

class Hypothesis(BaseModel):
    vulnerability_type: str
    endpoint: str
    method: str
    payload: Dict[str, Any]
    reasoning: str
    confidence: str
    use_victim_token: bool = False  # If True, victim token is used for IDOR testing

class Finding(BaseModel):
    hypothesis: Hypothesis
    response_code: int
    response_snippet: str
    confirmed: bool = False
    evidence: str = ""
    next_action: str = "refine"
    extracted_variables: Dict[str, Any] = Field(default_factory=dict)