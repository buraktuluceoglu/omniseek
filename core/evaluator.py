import re
from core.llm import LLMClient, extract_json
from core.models import Hypothesis, Finding
from core.prompts import EVALUATION_PROMPT

MAX_LLM_RETRIES = 2  # How many times self-correction is attempted on invalid JSON response


class Evaluator:
    LLM_ITERATION_THRESHOLD = 5  # LLM in the first 5 iterations, rule-based in the rest

    def __init__(self, llm: LLMClient):
        self.llm = llm

    def evaluate(self, hypothesis: Hypothesis, finding: Finding, iteration: int, attacker, victim) -> Finding:
        """Hybrid evaluator: rule-based first, LLM if not definitive."""
        # Fast-Fail — HTTP error codes do not indicate vulnerabilities
        error_codes = [400, 401, 403, 404, 405, 415, 422]
        if finding.response_code in error_codes:
            print(f"[*] Fast-Fail: HTTP {finding.response_code} received. Attack blocked by server.")
            finding.confirmed = False
            finding.evidence = f"Server rejected request with HTTP {finding.response_code}"
            finding.next_action = "refine"
            return finding

        if finding.response_code == 0:
            print("[*] Fast-Fail: Connection error. Skipping evaluation.")
            finding.confirmed = False
            finding.evidence = "Connection error - target unreachable"
            finding.next_action = "refine"
            return finding

        # Rule-based always runs first — catches clear patterns
        rule_finding = self._rule_based(hypothesis, finding, attacker, victim)
        if rule_finding.confirmed:
            print("[*] Rule-based Evaluator: Vulnerability CONFIRMED.")
            return rule_finding

        # Rule did not pass + early iteration -> LLM deep analysis
        if iteration < self.LLM_ITERATION_THRESHOLD:
            try:
                print("[*] Analyzing response with LLM Evaluator (Deep Analysis)...")
                serialized_hypo = self._serialize(hypothesis)

                user_info = ""
                if attacker:
                    user_info = f"\nREQUESTER (Attacker): email={attacker.email}, id={attacker.user_id}"
                if victim:
                    user_info += f"\nVICTIM: email={victim.email}, id={victim.user_id}"

                user_msg = (
                    f"Hypothesis:\n{serialized_hypo}\n\n"
                    f"HTTP Status Code: {finding.response_code}\n"
                    f"Response Snippet:\n{finding.response_snippet}\n\n"
                    f"{user_info}\n\n"
                    f"Does this confirm the vulnerability? Extract any useful variables (IDs, tokens) for future requests."
                )

                data = None
                last_error = ""
                for attempt in range(MAX_LLM_RETRIES + 1):
                    if attempt > 0:
                        print(f"[*] Self-correction attempt {attempt}/{MAX_LLM_RETRIES}...")
                        eval_msg = (
                            f"Your previous response was invalid. Error: {last_error}. "
                            f"Respond with ONLY a valid JSON object with fields: "
                            f"confirmed (bool), evidence (str), next_action (str), extracted_variables (dict)."
                        )
                    else:
                        eval_msg = user_msg
                    response = self.llm.ask(system_prompt=EVALUATION_PROMPT, user_message=eval_msg)
                    data = extract_json(response)
                    if data:
                        break
                    last_error = f"Not valid JSON. Raw: {response[:200]}"

                if data:
                    finding.confirmed = bool(data.get("confirmed", False))
                    finding.evidence = data.get("evidence", "LLM Evaluation")
                    finding.next_action = data.get("next_action", "refine")
                    finding.extracted_variables = data.get("extracted_variables", {})

                    if finding.confirmed and finding.response_code >= 400:
                        print(f"[*] Safety Override: LLM confirmed but HTTP {finding.response_code} is an error. Rejecting.")
                        finding.confirmed = False
                        finding.evidence += " [OVERRIDDEN: HTTP error code indicates rejection]"
                else:
                    finding.confirmed = False
                    finding.evidence = f"Failed to parse LLM evaluation after {MAX_LLM_RETRIES + 1} attempts"

                return finding

            except Exception as e:
                print(f"[-] LLM Evaluation Error: {e}")
                finding.confirmed = False
                finding.evidence = f"LLM Evaluation Exception: {str(e)}"
                return finding
        else:
            print("[*] Analyzing response with Rule-based Evaluator (Resource Saving Mode)...")
            return rule_finding

    def _rule_based(self, hypothesis: Hypothesis, finding: Finding, attacker, victim) -> Finding:
        """Improved rule-based evaluator."""
        code = finding.response_code
        body = finding.response_snippet.lower()
        endpoint = hypothesis.endpoint.lower()
        vuln_type = hypothesis.vulnerability_type.lower()

        # False Positive preventer for Auth (Login/Register) endpoints
        auth_endpoints = ["/login", "/logout", "/register", "/signup", "/auth", "/token", "/otp"]
        if any(skip in endpoint for skip in auth_endpoints):
            finding.confirmed = False
            finding.evidence = "Rule-based: Auth endpoint, HTTP 200 is expected behavior"
            finding.next_action = "skip"
            return finding

        # Global: If victim's email is in response -> cross-user data leakage is certain
        if code == 200:
            victim_email = victim.email.lower() if victim else ""
            if victim_email and victim_email in body:
                finding.confirmed = True
                finding.evidence = f"Rule-based: Cross-user exposure — victim ({victim_email}) data found in response"
                finding.next_action = "refine"
                return finding

        # IDOR check: Is there sensitive data on ID-based endpoint?
        if "idor" in vuln_type and code == 200:
            if any(k in body for k in ["order_id", "user_id"]):
                finding.confirmed = True
                finding.evidence = "Rule-based: HTTP 200 with sensitive data on ID-based endpoint (potential IDOR)"
            else:
                finding.confirmed = False
                finding.evidence = f"Rule-based: HTTP {code} but no cross-user data exposure detected"
            finding.next_action = "refine"
            return finding

        # Privilege Escalation check
        if "privilege" in vuln_type and code == 200:
            admin_indicators = ["isadmin", "admin", "mechanic_code", "all_users"]
            if any(k in body for k in admin_indicators):
                finding.confirmed = True
                finding.evidence = "Rule-based: Admin-level data accessible with user token"
            else:
                finding.confirmed = False
                finding.evidence = f"Rule-based: HTTP 200 but no admin-level data found"
            finding.next_action = "refine"
            return finding

        # Mass Assignment: Was role:admin accepted with POST /api/Users?
        if hypothesis.method == "POST" and "users" in endpoint and code == 201:
            if "role" in hypothesis.payload:
                finding.confirmed = True
                finding.evidence = f"Rule-based: Mass Assignment — server accepted 'role' field in user creation (HTTP 201)"
                finding.next_action = "refine"
                return finding

        # Price Manipulation / Coupon Abuse check
        if ("price" in vuln_type or "coupon" in vuln_type) and code == 200:
            if any(k in body for k in ["credit", "coupon successfully", "balance"]):
                finding.confirmed = True
                finding.evidence = "Rule-based: Credit/coupon manipulation appeared successful"
            elif "price" in vuln_type and hypothesis.method in ["PUT", "PATCH"] and "price" in body:
                finding.confirmed = True
                finding.evidence = f"Rule-based: Product price modification accepted (HTTP 200) — price manipulation confirmed"
            else:
                finding.confirmed = False
                finding.evidence = "Rule-based: HTTP 200 but no financial manipulation evidence"
            finding.next_action = "refine"
            return finding

        # Unauthorized write: vulnerability if normal user updates resource with PUT/PATCH/DELETE
        write_methods = ["PUT", "PATCH", "DELETE"]
        sensitive_paths = ["products", "users", "feedbacks", "complaints", "quantitys", "basketitems", "basket"]
        if hypothesis.method in write_methods and code == 200:
            if any(p in endpoint for p in sensitive_paths):
                finding.confirmed = True
                finding.evidence = f"Rule-based: Unauthorized {hypothesis.method} on {hypothesis.endpoint} returned 200 — potential privilege escalation / mass assignment"
                finding.next_action = "refine"
                return finding

        # Unauthorized GET access to private resources -> IDOR/Privilege Escalation
        if hypothesis.method == "GET" and code == 200:
            attacker_basket = str(attacker.vehicle_uuid) if attacker and attacker.vehicle_uuid else None
            url_ids = re.findall(r'/(\d+)', endpoint)
            if "/api/users" in endpoint:
                finding.confirmed = True
                finding.evidence = f"Rule-based: IDOR/Privilege Escalation — Attacker accessed user resource {hypothesis.endpoint}"
                finding.next_action = "refine"
                return finding
            if "/rest/basket" in endpoint and url_ids:
                if not attacker_basket or url_ids[0] != attacker_basket:
                    finding.confirmed = True
                    finding.evidence = f"Rule-based: IDOR — Attacker accessed basket {url_ids[0]} (own basket: {attacker_basket})"
                    finding.next_action = "refine"
                    return finding

        # Coupon Abuse: Was coupon successfully applied?
        if "/coupon/" in endpoint and code == 200:
            finding.confirmed = True
            finding.evidence = f"Rule-based: Coupon successfully applied at {hypothesis.endpoint} (HTTP 200)"
            finding.next_action = "refine"
            return finding

        # Workflow Bypass: Checking out someone else's basket
        if "/checkout" in endpoint and code == 200:
            attacker_basket = str(attacker.vehicle_uuid) if attacker and attacker.vehicle_uuid else None
            url_ids = re.findall(r'/(\d+)', endpoint)
            if url_ids and attacker_basket and url_ids[0] != attacker_basket:
                finding.confirmed = True
                finding.evidence = f"Rule-based: Workflow Bypass — Attacker checked out basket {url_ids[0]} (own: {attacker_basket})"
                finding.next_action = "refine"
                return finding

        # HTTP 500 — Possible logic flaw but not definitive
        if code == 500:
            finding.confirmed = False
            finding.evidence = "Rule-based: HTTP 500 Internal Server Error (server crash, not confirmed vulnerability)"
            finding.next_action = "refine"
            return finding

        # Default: unconfirmed
        finding.confirmed = False
        finding.evidence = f"Rule-based: No vulnerability pattern matched (HTTP {code})"
        finding.next_action = "refine"
        return finding

    def _serialize(self, hypothesis: Hypothesis) -> str:
        try:
            return hypothesis.model_dump_json(indent=2)
        except AttributeError:
            return hypothesis.json(indent=2)
