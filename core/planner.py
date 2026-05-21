import json
import re
import random
from core.llm import LLMClient, extract_json
from core.models import Hypothesis, Finding
from core.prompts import HYPOTHESIS_PROMPT

CONTEXT_WINDOW_SIZE = 3  # We only give the last 3 tests to the LLM to prevent context bloat
MAX_LLM_RETRIES = 2  # How many times self-correction is attempted on invalid JSON or Pydantic error
MOCK_MODE = False  # Set this to True to bypass LLM loops and perform quick tests
MOCK_INDEX = 0

MOCK_HYPOTHESES = [
    {
        "vulnerability_type": "BOLA",
        "endpoint": "/workshop/api/shop/orders",
        "method": "GET",
        "payload": {},
        "reasoning": "Mock: Checking if we can read other orders",
        "use_victim_token": True,
        "confidence": "High"
    },
    {
        "vulnerability_type": "Price Manipulation",
        "endpoint": "/workshop/api/shop/orders",
        "method": "POST",
        "payload": {"product_id": 1, "quantity": -5},
        "reasoning": "Mock: Negative quantity test",
        "use_victim_token": False,
        "confidence": "High"
    },
    {
        "vulnerability_type": "Privilege Escalation",
        "endpoint": "/workshop/api/mechanic/mechanic_profile",
        "method": "GET",
        "payload": {},
        "reasoning": "Mock: User accessing mechanic endpoint",
        "use_victim_token": False,
        "confidence": "High"
    }
]


def _infer_vuln_type(ep) -> str:
    """Infers the vulnerability type from the endpoint pattern (for fallback hypotheses)."""
    path = ep.path.lower()
    method = ep.method
    if "/coupon/" in path: return "Coupon Abuse"
    if "/checkout" in path: return "Workflow Bypass"
    if method == "POST" and "users" in path: return "Mass Assignment"
    if method in ["PUT", "PATCH"] and "products" in path: return "Price Manipulation"
    if "users" in path: return "Privilege Escalation"
    return "BOLA"


def _fallback_payload(ep) -> dict:
    """Generates meaningful payload according to endpoint type for fallback hypothesis."""
    path = ep.path.lower()
    method = ep.method
    if method == "PUT" and "products" in path:
        return {"price": 0}
    if method in ["PUT", "PATCH"] and "basketitems" in path:
        return {"quantity": -100}
    if method == "POST" and "users" in path:
        import random, string
        suffix = ''.join(random.choices(string.ascii_lowercase, k=6))
        return {"email": f"admin_{suffix}@test.com", "password": "test123", "role": "admin"}
    if method == "POST" and "feedbacks" in path:
        return {"rating": 5, "comment": "test", "UserId": 1}
    if method == "POST" and "complaints" in path:
        return {"message": "test complaint", "UserId": 1}
    return {}


class Planner:
    def __init__(self, llm: LLMClient):
        self.llm = llm
        self._retry_count = 0  # Loop detection counter

    def generate(
        self,
        base_context: str,
        history: list,
        memory: dict,
        tested_endpoints: set,
        attacker,
        victim,
        available_endpoints: list = None,
    ) -> Hypothesis | None:
        """Sends context to the LLM and generates a new attack hypothesis."""
        global MOCK_INDEX
        if MOCK_MODE:
            print("[*] MOCK MODE ACTIVE: Returning pre-defined fast hypothesis...")
            if MOCK_INDEX < len(MOCK_HYPOTHESES):
                data = MOCK_HYPOTHESES[MOCK_INDEX]
                MOCK_INDEX += 1
                test_key = f"{data['method']}:{data['endpoint']}"
                tested_endpoints.add(test_key)
                return Hypothesis(**data)
            else:
                return Hypothesis(vulnerability_type="Stop", endpoint="/stop", method="GET", payload={}, reasoning="Out of mocks", next_action="stop", confidence="High")

        try:
            # Sliding Window Context
            recent_tests = history[-CONTEXT_WINDOW_SIZE:]
            history_text = "\n".join([
                f"Tested {f.hypothesis.method} {f.hypothesis.endpoint} -> {f.response_code} ({'Confirmed' if f.confirmed else 'Failed'})"
                for f in recent_tests
            ])

            warning_msg = ""
            if self._retry_count > 0:
                warning_msg = "\n[!!!] CRITICAL WARNING: You previously generated an endpoint that was already tested. You MUST select a completely DIFFERENT endpoint from the API Context.\n"

            # Add user context information
            user_context = ""
            if attacker and victim:
                user_context = (
                    f"\nUSER CONTEXTS:\n"
                    f"  ATTACKER: email={attacker.email}, id={attacker.user_id}, "
                    f"credit={attacker.available_credit}, vehicle={attacker.vehicle_uuid}\n"
                    f"  VICTIM: email={victim.email}, id={victim.user_id}, "
                    f"credit={victim.available_credit}, vehicle={victim.vehicle_uuid}\n"
                )

            user_msg = (
                f"Analyze the API and generate 1 NEW attack hypothesis.\n"
                f"{warning_msg}\n"
                f"ALREADY TESTED (STRICTLY FORBIDDEN TO REUSE):\n{list(tested_endpoints)}\n\n"
                f"RECENT EXECUTION HISTORY:\n{history_text}\n\n"
                f"{user_context}\n"
                f"CURRENT MEMORY STATE (Use these variables for multi-step workflows):\n{json.dumps(memory, indent=2)}\n\n"
                f"API Context:\n{base_context}"
            )

            last_error = ""
            for attempt in range(MAX_LLM_RETRIES + 1):
                if attempt > 0:
                    print(f"[*] Self-correction attempt {attempt}/{MAX_LLM_RETRIES}...")
                    user_msg = (
                        f"Your previous response was invalid. Error: {last_error}. "
                        f"Respond with ONLY a valid JSON object with fields: "
                        f"vulnerability_type, endpoint, method, payload, reasoning, confidence."
                    )
                response = self.llm.ask(system_prompt=HYPOTHESIS_PROMPT, user_message=user_msg)
                data = extract_json(response)
                if not data:
                    last_error = f"Not valid JSON. Raw: {response[:200]}"
                    continue

                endpoint = data.get("endpoint", "")
                # Simple safety check to prevent fabricated dynamic parameters not present in memory
                endpoint = re.sub(r"\{[^}]+\}", "1", endpoint)
                data["endpoint"] = endpoint
                test_key = f"{data.get('method', 'GET')}:{endpoint}"

                # Empty endpoint = invalid response, not a duplicate
                if not endpoint:
                    last_error = "LLM returned empty endpoint field"
                    continue

                # HTTP method should not be the last segment of the URL (e.g. /api/Products/1/PUT)
                if re.search(r'/(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)(/\d+)?/?$', endpoint, re.IGNORECASE):
                    last_error = f"Malformed endpoint with HTTP method in path: {endpoint}"
                    continue

                # Loop detection
                if test_key in tested_endpoints:
                    self._retry_count += 1
                    print(f"[-] Duplicate hypothesis detected ({test_key}). Retry {self._retry_count}/3")
                    if self._retry_count >= 1:
                        self.llm.reset()
                        self._retry_count = 0
                        if available_endpoints:
                            untested = [
                                ep for ep in available_endpoints
                                if f"{ep.method}:{ep.path}" not in tested_endpoints
                            ]
                            if untested:
                                ep = random.choice(untested)
                                normalized_path = re.sub(r"\{[^}]+\}", "1", ep.path)
                                fallback_key = f"{ep.method}:{normalized_path}"
                                tested_endpoints.add(fallback_key)
                                print(f"[*] Fallback: auto-selected untested endpoint → {ep.method} {normalized_path}")
                                return Hypothesis(
                                    vulnerability_type=_infer_vuln_type(ep),
                                    endpoint=normalized_path,
                                    method=ep.method,
                                    payload=_fallback_payload(ep),
                                    reasoning="Fallback: LLM looping, auto-selected untested endpoint",
                                    confidence="Low",
                                    use_victim_token=False
                                )
                    return None

                self._retry_count = 0
                tested_endpoints.add(test_key)

                # Convert use_victim_token field to boolean
                data["use_victim_token"] = bool(data.get("use_victim_token", False))

                try:
                    try:
                        return Hypothesis.model_validate(data)
                    except AttributeError:
                        return Hypothesis.parse_obj(data)
                except Exception as e:
                    last_error = str(e)
                    continue

            print(f"[-] LLM failed after {MAX_LLM_RETRIES + 1} attempts. Last error: {last_error}")
            return None

        except Exception as e:
            print(f"[-] Unexpected error in generate(): {e}")
            return None
