import httpx
from core.models import Hypothesis, Finding, UserContext

MAX_HTTP_RETRIES = 1
RETRIABLE_CODES = {502, 503}


class Fuzzer:
    def __init__(self, base_url: str, attacker: UserContext = None, victim: UserContext = None):
        self.base_url = base_url.rstrip("/")
        self.attacker = attacker
        self.victim = victim
        self.client = httpx.Client(timeout=10.0)

    def _get_headers(self, use_victim_token: bool = False) -> dict:
        """Selects the correct user's token based on the Hypothesis."""
        headers = {}
        
        if use_victim_token and self.victim and self.victim.token:
            headers["Authorization"] = f"Bearer {self.victim.token}"
        elif self.attacker and self.attacker.token:
            headers["Authorization"] = f"Bearer {self.attacker.token}"
        
        return headers

    def execute(self, hypothesis: Hypothesis) -> Finding:
        url = self.base_url + hypothesis.endpoint
        payload = hypothesis.payload
        headers = self._get_headers(hypothesis.use_victim_token)

        token_owner = "victim" if hypothesis.use_victim_token else "attacker"
        print(f"\n[*] Testing: {hypothesis.method} {url}")
        print(f"[*] Token: {token_owner} | Payload: {payload}")

        last_exc = None
        for attempt in range(MAX_HTTP_RETRIES + 1):
            try:
                if hypothesis.method == "GET":
                    response = self.client.get(url, params=payload, headers=headers)
                elif hypothesis.method == "POST":
                    response = self.client.post(url, json=payload, headers=headers)
                elif hypothesis.method == "PUT":
                    response = self.client.put(url, json=payload, headers=headers)
                elif hypothesis.method == "DELETE":
                    response = self.client.delete(url, headers=headers)
                elif hypothesis.method == "PATCH":
                    response = self.client.patch(url, json=payload, headers=headers)
                else:
                    response = self.client.get(url, headers=headers)

                if response.status_code in RETRIABLE_CODES and attempt < MAX_HTTP_RETRIES:
                    print(f"[*] HTTP {response.status_code}, retrying ({attempt + 1}/{MAX_HTTP_RETRIES})...")
                    continue

                # Snippet to prevent context bloat
                response_text = response.text[:500]
                print(f"[+] Response: HTTP {response.status_code}")
                return Finding(
                    hypothesis=hypothesis,
                    response_code=response.status_code,
                    response_snippet=response_text,
                    confirmed=False,
                    evidence=""
                )

            except (httpx.ConnectError, httpx.TimeoutException) as e:
                last_exc = e
                if attempt < MAX_HTTP_RETRIES:
                    print(f"[-] Connection error, retrying... ({e})")
                    continue
            except Exception as e:
                last_exc = e
                break

        print(f"[-] HTTP Error: {last_exc}")
        return Finding(
            hypothesis=hypothesis,
            response_code=0,
            response_snippet=str(last_exc),
            confirmed=False,
            evidence="Connection error"
        )

    def close(self):
        self.client.close()