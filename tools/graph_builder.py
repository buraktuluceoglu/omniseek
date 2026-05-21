import networkx as nx
from core.models import Endpoint

# crAPI-specific workflow patterns
WORKFLOW_PATTERNS = [
    ["signup", "login", "dashboard"],
    ["login", "products", "orders", "return_order"],
    ["login", "validate-coupon", "apply_coupon", "orders"],
    ["login", "vehicles", "location"],
    ["login", "mechanic", "contact_mechanic"],
    ["login", "videos", "convert_video"],
    ["login", "change-email", "verify-email-token"],
    ["forget-password", "check-otp", "reset-password"],
    ["new-coupon", "validate-coupon", "apply_coupon"],
]

# Suspicious parameter names indicating potential logic flaws
SUSPICIOUS_PARAMS = [
    # General IDOR indicators
    "id", "user_id", "order_id", "account_id",
    # Privilege Escalation indicators
    "role", "admin", "mechanic_code",
    # Price manipulation indicators
    "price", "amount", "quantity", "credit",
    # Coupon abuse indicators
    "coupon", "coupon_code", "discount",
    # Token/auth indicators
    "token", "otp",
    # crAPI-specific indicators
    "vin", "pincode", "vehicle_uuid", "vehicleId",
    "video_id", "postId",
    # General
    "username", "status", "email",
    # Service request indicators
    "mechanic_api", "repeat_request_if_failed", "number_of_repeats",
]

def build_graph(endpoints: list[Endpoint]) -> nx.DiGraph:
    G = nx.DiGraph()

    # Add each endpoint as a node
    for ep in endpoints:
        suspicious = any(
            param in SUSPICIOUS_PARAMS
            for param in ep.parameters.keys()
        )
        G.add_node(
            ep.path,
            method=ep.method,
            summary=ep.summary,
            parameters=ep.parameters,
            suspicious=suspicious,
            tags=ep.tags
        )

    # Add edges based on workflow patterns
    for pattern in WORKFLOW_PATTERNS:
        matched = []
        for ep in endpoints:
            for keyword in pattern:
                if keyword in ep.path.lower():
                    matched.append((keyword, ep.path))
                    break

        matched.sort(key=lambda x: pattern.index(x[0]))
        for i in range(len(matched) - 1):
            G.add_edge(matched[i][1], matched[i+1][1])

    # Establish relationship between different HTTP methods on the same resource
    # (e.g., relationship between GET /orders/{id} and PUT /orders/{id})
    path_groups = {}
    for ep in endpoints:
        # Normalize path template (remove parameters)
        base_path = ep.path.split("{")[0].rstrip("/")
        if base_path not in path_groups:
            path_groups[base_path] = []
        path_groups[base_path].append(ep)

    for base_path, eps in path_groups.items():
        if len(eps) > 1:
            for i in range(len(eps) - 1):
                G.add_edge(eps[i].path, eps[i+1].path, relation="same_resource")

    return G

def get_suspicious_endpoints(G: nx.DiGraph) -> list[dict]:
    suspicious = []
    for node, data in G.nodes(data=True):
        if data.get("suspicious"):
            suspicious.append({
                "path": node,
                "method": data["method"],
                "summary": data["summary"],
                "parameters": data["parameters"],
                "reason": [
                    p for p in data["parameters"].keys()
                    if p in SUSPICIOUS_PARAMS
                ]
            })
    return suspicious

def format_graph_for_llm(G: nx.DiGraph, suspicious: list[dict]) -> str:
    lines = ["=== WORKFLOW GRAPH ==="]

    lines.append("\nEndpoint Relationships (Attack Chains):")
    for edge in G.edges(data=True):
        relation = edge[2].get("relation", "workflow")
        lines.append(f"  {edge[0]} → {edge[1]} [{relation}]")

    lines.append("\nSuspicious Endpoints (Priority Targets):")
    for ep in suspicious:
        params = ", ".join(ep["reason"])
        lines.append(f"  ⚠ {ep['method']} {ep['path']} | suspicious params: [{params}] | {ep['summary']}")

    return "\n".join(lines)