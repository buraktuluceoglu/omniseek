import httpx
import random
import string
from core.models import UserContext

# Automatically detect target system: "juiceshop" or "crapi"
def _detect_target(base_url: str) -> str:
    try:
        r = httpx.get(f"{base_url}/rest/user/whoami", timeout=5)
        if r.status_code in (200, 401):
            return "juiceshop"
    except Exception:
        pass
    return "crapi"


class AuthManager:
    """
    Autonomous user creation and JWT token management.
    Supports crAPI and OWASP Juice Shop, target is automatically detected.
    """

    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        self.client = httpx.Client(timeout=10.0)
        self.attacker: UserContext | None = None
        self.victim: UserContext | None = None
        self.target = _detect_target(self.base_url)
        print(f"[*] Target system detected: {self.target.upper()}")

    def _random_suffix(self, length: int = 6) -> str:
        return "".join(random.choices(string.ascii_lowercase + string.digits, k=length))

    # ── Juice Shop ──────────────────────────────────────────────────────────

    def _js_signup(self, email: str, password: str) -> bool:
        """Creates new user registration in Juice Shop."""
        url = f"{self.base_url}/api/Users"
        payload = {
            "email": email,
            "password": password,
            "passwordRepeat": password,
            "securityQuestion": {"id": 1, "question": "Your eldest siblings middle name?"},
            "securityAnswer": "omni"
        }
        try:
            r = self.client.post(url, json=payload)
            if r.status_code == 201:
                print(f"[+] Signup successful: {email}")
                return True
            body = r.text[:200]
            if "already" in body.lower() or "exists" in body.lower():
                print(f"[*] User already exists: {email}")
                return True
            print(f"[-] Signup failed for {email}: HTTP {r.status_code} — {body}")
            return False
        except Exception as e:
            print(f"[-] Signup error: {e}")
            return False

    def _js_login(self, email: str, password: str) -> tuple[str | None, int | None]:
        """Logs in to Juice Shop and returns (token, basket_id)."""
        url = f"{self.base_url}/rest/user/login"
        try:
            r = self.client.post(url, json={"email": email, "password": password})
            if r.status_code == 200:
                auth = r.json().get("authentication", {})
                token = auth.get("token")
                bid = auth.get("bid")
                if token:
                    print(f"[+] Login successful: {email} (basket_id={bid})")
                    return token, bid
            print(f"[-] Login failed for {email}: HTTP {r.status_code}")
            return None, None
        except Exception as e:
            print(f"[-] Login error: {e}")
            return None, None

    def _js_get_user_id(self, email: str, token: str) -> int:
        """Finds user ID by email in Juice Shop."""
        headers = {"Authorization": f"Bearer {token}"}
        try:
            r = self.client.get(f"{self.base_url}/api/Users", headers=headers)
            if r.status_code == 200:
                users = r.json().get("data", [])
                for u in users:
                    if u.get("email") == email:
                        return u.get("id", 0)
        except Exception:
            pass
        return 0

    def _js_build_context(self, email: str, password: str) -> UserContext | None:
        token, bid = self._js_login(email, password)
        if not token:
            return None
        user_id = self._js_get_user_id(email, token)
        return UserContext(
            email=email,
            token=token,
            user_id=user_id,
            role="customer",
            available_credit=0,
            vehicle_uuid=str(bid) if bid else ""  # store basket_id in the vehicle_uuid field
        )

    # ── crAPI ───────────────────────────────────────────────────────────────

    def _crapi_signup(self, email: str, name: str, number: str, password: str) -> bool:
        url = f"{self.base_url}/identity/api/auth/signup"
        try:
            r = self.client.post(url, json={"email": email, "name": name, "number": number, "password": password})
            if r.status_code == 200:
                print(f"[+] Signup successful: {email}")
                return True
            body = r.text[:200]
            if "already" in body.lower() or "registered" in body.lower():
                print(f"[*] User already exists: {email}")
                return True
            print(f"[-] Signup failed for {email}: HTTP {r.status_code} — {body}")
            return False
        except Exception as e:
            print(f"[-] Signup error: {e}")
            return False

    def _crapi_login(self, email: str, password: str) -> str | None:
        url = f"{self.base_url}/identity/api/auth/login"
        try:
            r = self.client.post(url, json={"email": email, "password": password})
            if r.status_code == 200:
                token = r.json().get("token", "")
                if token:
                    print(f"[+] Login successful: {email}")
                    return token
            print(f"[-] Login failed for {email}: HTTP {r.status_code}")
            return None
        except Exception as e:
            print(f"[-] Login error: {e}")
            return None

    def _crapi_build_context(self, email: str, token: str) -> UserContext:
        headers = {"Authorization": f"Bearer {token}"}
        dashboard = {}
        vehicle_uuid = ""
        try:
            r = self.client.get(f"{self.base_url}/identity/api/v2/user/dashboard", headers=headers)
            if r.status_code == 200:
                dashboard = r.json()
        except Exception:
            pass
        try:
            r = self.client.get(f"{self.base_url}/identity/api/v2/vehicle/vehicles", headers=headers)
            if r.status_code == 200:
                vehicles = r.json()
                if vehicles and isinstance(vehicles, list):
                    vehicle_uuid = vehicles[0].get("uuid", "")
        except Exception:
            pass
        return UserContext(
            email=email,
            token=token,
            user_id=dashboard.get("id", 0),
            role=dashboard.get("role", "ROLE_USER"),
            available_credit=dashboard.get("available_credit", 0),
            vehicle_uuid=vehicle_uuid
        )

    # ── Common Interface ────────────────────────────────────────────────────

    def create_test_users(self) -> bool:
        suffix = self._random_suffix()
        password = "OmniSeek!123"
        attacker_email = f"attacker_{suffix}@test.com"
        victim_email = f"victim_{suffix}@test.com"

        print("\n[*] Creating test users for multi-user testing...")
        print(f"    Attacker: {attacker_email}")
        print(f"    Victim:   {victim_email}\n")

        if self.target == "juiceshop":
            if not self._js_signup(attacker_email, password):
                return False
            if not self._js_signup(victim_email, password):
                return False
            self.attacker = self._js_build_context(attacker_email, password)
            self.victim = self._js_build_context(victim_email, password)
        else:
            if not self._crapi_signup(attacker_email, f"Attacker_{suffix}", f"555{random.randint(1000000, 9999999)}", password):
                return False
            if not self._crapi_signup(victim_email, f"Victim_{suffix}", f"555{random.randint(1000000, 9999999)}", password):
                return False
            attacker_token = self._crapi_login(attacker_email, password)
            victim_token = self._crapi_login(victim_email, password)
            if not attacker_token or not victim_token:
                return False
            self.attacker = self._crapi_build_context(attacker_email, attacker_token)
            self.victim = self._crapi_build_context(victim_email, victim_token)

        if not self.attacker or not self.victim:
            print("[-] Failed to build user contexts.")
            return False

        print(f"\n[+] Attacker context: id={self.attacker.user_id}, basket/credit={self.attacker.vehicle_uuid or self.attacker.available_credit}")
        print(f"[+] Victim context:   id={self.victim.user_id}, basket/credit={self.victim.vehicle_uuid or self.victim.available_credit}")
        return True

    def create_from_token(self, token: str) -> bool:
        suffix = self._random_suffix()
        victim_email = f"victim_{suffix}@test.com"
        password = "OmniSeek!123"

        if self.target == "juiceshop":
            # Extract attacker context from token
            try:
                r = self.client.get(f"{self.base_url}/rest/user/whoami", headers={"Authorization": f"Bearer {token}"})
                user_data = r.json().get("user", {}) if r.status_code == 200 else {}
            except Exception:
                user_data = {}
            self.attacker = UserContext(
                email=user_data.get("email", "unknown@test.com"),
                token=token,
                user_id=user_data.get("id", 0),
                role=user_data.get("role", "customer"),
                available_credit=0,
            )
            if self._js_signup(victim_email, password):
                self.victim = self._js_build_context(victim_email, password)
                if self.victim:
                    return True
        else:
            dashboard = {}
            try:
                r = self.client.get(f"{self.base_url}/identity/api/v2/user/dashboard", headers={"Authorization": f"Bearer {token}"})
                if r.status_code == 200:
                    dashboard = r.json()
            except Exception:
                pass
            self.attacker = UserContext(
                email=dashboard.get("email", "unknown@test.com"),
                token=token,
                user_id=dashboard.get("id", 0),
                role=dashboard.get("role", "ROLE_USER"),
                available_credit=dashboard.get("available_credit", 0),
            )
            if self._crapi_signup(victim_email, f"Victim_{suffix}", f"555{random.randint(1000000, 9999999)}", password):
                victim_token = self._crapi_login(victim_email, password)
                if victim_token:
                    self.victim = self._crapi_build_context(victim_email, victim_token)
                    return True

        print("[!] Could not create victim account. Running in single-user mode.")
        self.victim = self.attacker
        return True

    def close(self):
        self.client.close()
