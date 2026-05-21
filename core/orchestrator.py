import re
import random
from core.llm import LLMClient
from core.models import Hypothesis, Finding
from core.planner import Planner, _fallback_payload, _infer_vuln_type
from core.evaluator import Evaluator
from tools.swagger_parser import discover_swagger, load_swagger, parse_endpoints, format_for_llm
from tools.graph_builder import build_graph, get_suspicious_endpoints, format_graph_for_llm
from tools.fuzzer import Fuzzer
from tools.auth_manager import AuthManager
from tools.reporter import init_db, save_finding, generate_report

MAX_ITERATIONS = 20  # Increased iterations due to memory optimization


class Orchestrator:
    def __init__(self, base_url: str, auth_token: str = None, swagger_url: str = None):
        self.base_url = base_url
        self.swagger_url = swagger_url
        self.auth_token = auth_token
        self.llm = LLMClient()
        self.auth = AuthManager(base_url)
        self.fuzzer = None
        self.planner = Planner(self.llm)
        self.evaluator = Evaluator(self.llm)

        self.findings = []
        self.execution_history = []
        self.memory = {}

        init_db()

    def _setup_auth(self) -> bool:
        """Runs autonomous or manual auth flow."""
        if self.auth_token:
            print("[*] Using manually provided token...")
            return self.auth.create_from_token(self.auth_token)
        else:
            return self.auth.create_test_users()

    def _seed_memory(self):
        """Seeds initial user information into the memory state (for LLM to use)."""
        if self.auth.attacker:
            self.memory["attacker_email"] = self.auth.attacker.email
            self.memory["attacker_user_id"] = self.auth.attacker.user_id
            self.memory["attacker_credit"] = self.auth.attacker.available_credit
            if self.auth.attacker.vehicle_uuid:
                self.memory["attacker_vehicle_uuid"] = self.auth.attacker.vehicle_uuid

        if self.auth.victim and self.auth.victim.email != self.auth.attacker.email:
            self.memory["victim_email"] = self.auth.victim.email
            self.memory["victim_user_id"] = self.auth.victim.user_id
            self.memory["victim_credit"] = self.auth.victim.available_credit
            if self.auth.victim.vehicle_uuid:
                self.memory["victim_vehicle_uuid"] = self.auth.victim.vehicle_uuid

    def run(self):
        self.tested_endpoints = set()
        print("\n" + "="*60)
        print("   OmniSeek Agent — Business Logic Vulnerability Scanner")
        print("="*60)
        print(f"[*] Target: {self.base_url}\n")

        # 1. Auth Setup
        if not self._setup_auth():
            print("[-] Authentication setup failed. Agent stopping.")
            return

        # Create fuzzer with auth contexts
        self.fuzzer = Fuzzer(self.base_url, self.auth.attacker, self.auth.victim)

        # Seed initial user information into memory
        self._seed_memory()

        # 2. Swagger Discovery
        swagger_data = discover_swagger(self.base_url)
        if not swagger_data:
            if not self.swagger_url:
                print("[-] Swagger not found automatically.")
                self.swagger_url = input("Enter Swagger URL manually: ").strip()
            swagger_data = load_swagger(self.swagger_url)

        if not swagger_data:
            print("[-] Failed to load Swagger. Agent stopping.")
            return

        # 3. Swagger Discovery
        endpoints = parse_endpoints(swagger_data)
        if not endpoints:
            print("[-] No endpoints found.")
            return

        # 4. Graph Construction
        G = build_graph(endpoints)
        suspicious = get_suspicious_endpoints(G)
        print(f"[+] Detected {len(suspicious)} suspicious endpoints.")

        # 5. Prepare Base Context — Only suspicious + workflow endpoints
        endpoints_text = format_for_llm(endpoints)
        graph_text = format_graph_for_llm(G, suspicious)

        full_context = f"{endpoints_text}\n\n{graph_text}"
        if len(full_context) > 4000:
            suspicious_eps = [ep for ep in endpoints if any(
                p in ["id", "user_id", "order_id", "price", "amount", "quantity",
                       "coupon_code", "role", "token", "video_id", "vin", "vehicleId",
                       "mechanic_code", "status", "postId", "email", "otp",
                       "mechanic_api", "repeat_request_if_failed", "number_of_repeats",
                       "pincode", "credit", "discount"]
                for p in ep.parameters.keys()
            )]
            important_paths = ["/dashboard", "/products", "/orders/all", "/vehicles",
                               "/mechanic/", "/management/users"]
            for ep in endpoints:
                if any(imp in ep.path for imp in important_paths) and ep not in suspicious_eps:
                    suspicious_eps.append(ep)

            endpoints_text = format_for_llm(suspicious_eps)
            base_context = f"{endpoints_text}\n\n{graph_text}"
            print(f"[*] Context optimized: {len(suspicious_eps)}/{len(endpoints)} endpoints sent to LLM")
        else:
            base_context = full_context

        # 6. Agent Loop
        print(f"\n[*] Starting Agent Loop (Max Iterations: {MAX_ITERATIONS})...\n")

        for iteration in range(MAX_ITERATIONS):
            print(f"\n--- Iteration {iteration + 1}/{MAX_ITERATIONS} ---")

            # In each iteration, only send untested endpoints to the LLM
            # Normalize Swagger path: Compare /api/Products/{id} with /api/Products/1
            untested_eps = [
                ep for ep in endpoints
                if re.sub(r"\{[^}]+\}", "1", f"{ep.method}:{ep.path}") not in self.tested_endpoints
                and f"{ep.method}:{ep.path}" not in self.tested_endpoints
            ]
            if not untested_eps:
                print("[*] All endpoints tested. Stopping.")
                break
            dynamic_context = f"{format_for_llm(untested_eps)}\n\n{graph_text}"

            # Hypothesis Generation — Delegate to Planner
            hypothesis = self.planner.generate(
                dynamic_context,
                self.execution_history,
                self.memory,
                self.tested_endpoints,
                self.auth.attacker,
                self.auth.victim,
                available_endpoints=untested_eps,
            )
            if not hypothesis:
                # LLM failed to generate — select randomly from untested endpoints
                if untested_eps:
                    ep = random.choice(untested_eps)
                    normalized_path = re.sub(r"\{[^}]+\}", "1", ep.path)
                    fallback_key = f"{ep.method}:{normalized_path}"
                    self.tested_endpoints.add(fallback_key)
                    print(f"[*] Orchestrator fallback: LLM failed, auto-selected → {ep.method} {normalized_path}")
                    hypothesis = Hypothesis(
                        vulnerability_type=_infer_vuln_type(ep),
                        endpoint=normalized_path,
                        method=ep.method,
                        payload=_fallback_payload(ep),
                        reasoning="Orchestrator fallback: LLM generation failed",
                        confidence="Low",
                        use_victim_token=False
                    )
                else:
                    print("[-] Failed to generate hypothesis. Skipping iteration.")
                    dummy_finding = Finding(
                        hypothesis=Hypothesis(vulnerability_type="None", endpoint="/skip", method="GET", payload={}, reasoning="Skipped", confidence="Low"),
                        response_code=0,
                        response_snippet="Skipped due to generation failure.",
                        confirmed=False
                    )
                    self.execution_history.append(dummy_finding)
                    continue

            # Execute HTTP Request
            finding = self.fuzzer.execute(hypothesis)

            # Evaluate Response — Delegate to Evaluator
            finding = self.evaluator.evaluate(
                hypothesis,
                finding,
                iteration,
                self.auth.attacker,
                self.auth.victim,
            )

            # Update System State and Memory
            self.findings.append(finding)
            self.execution_history.append(finding)
            save_finding(finding)

            # Save extracted variables for workflow hops (capped at 15)
            if finding.extracted_variables:
                for k, v in finding.extracted_variables.items():
                    if v is None and self.memory.get(k) is not None:
                        continue  # Do not overwrite a non-None value with None
                    self.memory[k] = v
                if len(self.memory) > 15:
                    self.memory = dict(list(self.memory.items())[-15:])
                print(f"[*] Updated Memory State: {self.memory}")

            if finding.confirmed:
                print(f"[!!!] VULNERABILITY CONFIRMED: {hypothesis.vulnerability_type} at {hypothesis.endpoint}")

            # Stop condition received from LLM
            if finding.next_action == "stop":
                print("\n[*] Agent signaled test completion.")
                break

        # 7. Report Generation
        self.fuzzer.close()
        self.auth.close()
        report_path = generate_report(self.findings, self.base_url)

        confirmed = [f for f in self.findings if f.confirmed]
        print(f"\n[+] Scanning Complete. Confirmed Vulnerabilities: {len(confirmed)}/{len(self.findings)}")
        print(f"[+] Report saved at: {report_path}")
