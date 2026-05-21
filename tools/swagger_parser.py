import httpx
import json
from core.models import Endpoint

SWAGGER_PROBE_PATHS = [
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/openapi.json",
    "/api-docs",
    "/api/swagger.json",
    "/v1/api-docs",
    "/docs/swagger.json",
]

def resolve_ref(ref_path: str, swagger_data: dict) -> dict:
    """
    Resolves OpenAPI $ref references recursively.
    Example: "#/components/schemas/OtpForm" → returns the corresponding schema dict.
    """
    if not ref_path.startswith("#/"):
        return {}

    parts = ref_path.lstrip("#/").split("/")
    current = swagger_data

    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return {}

    # The resolved schema might also have $ref (nested), resolve them too
    if isinstance(current, dict):
        resolved = {}
        for key, value in current.items():
            if isinstance(value, dict) and "$ref" in value:
                resolved[key] = resolve_ref(value["$ref"], swagger_data)
            else:
                resolved[key] = value
        return resolved

    return current

def resolve_schema(schema: dict, swagger_data: dict) -> dict:
    """
    Completely resolves a schema object (including $ref).
    Follows nested $ref references as well.
    """
    if not isinstance(schema, dict):
        return schema

    # Resolve if directly a $ref
    if "$ref" in schema:
        return resolve_ref(schema["$ref"], swagger_data)

    # Resolve $ref's inside properties
    if "properties" in schema:
        resolved_props = {}
        for prop_name, prop_value in schema["properties"].items():
            if isinstance(prop_value, dict) and "$ref" in prop_value:
                resolved_props[prop_name] = resolve_ref(prop_value["$ref"], swagger_data)
            else:
                resolved_props[prop_name] = prop_value
        schema = {**schema, "properties": resolved_props}

    # Resolve $ref's inside items (for array types)
    if "items" in schema and isinstance(schema["items"], dict) and "$ref" in schema["items"]:
        schema = {**schema, "items": resolve_ref(schema["items"]["$ref"], swagger_data)}

    return schema

def discover_swagger(base_url: str) -> dict | None:
    base_url = base_url.rstrip("/")
    print("[*] Automatically searching for Swagger/OpenAPI definition...")

    for path in SWAGGER_PROBE_PATHS:
        try:
            url = base_url + path
            response = httpx.get(url, timeout=5.0)
            if response.status_code == 200:
                data = response.json()
                if "paths" in data or "swagger" in data or "openapi" in data:
                    print(f"[+] Swagger found at: {url}")
                    return data
        except Exception:
            continue

    print("[-] Swagger definition not found automatically.")
    return None

def load_swagger(source: str) -> dict | None:
    if source.startswith("http"):
        try:
            response = httpx.get(source, timeout=10.0)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            print(f"[-] Failed to load Swagger from URL: {e}")
            return None
    else:
        try:
            with open(source, "r", encoding="utf-8") as file:
                return json.load(file)
        except Exception as e:
            print(f"[-] Failed to read Swagger file: {e}")
            return None

def parse_endpoints(swagger_data: dict) -> list[Endpoint]:
    endpoints = []
    base_url = ""
    
    if "servers" in swagger_data:
        base_url = swagger_data["servers"][0].get("url", "")
    elif "host" in swagger_data:
        scheme = swagger_data.get("schemes", ["http"])[0]
        base_url = f"{scheme}://{swagger_data['host']}{swagger_data.get('basePath', '')}"

    paths = swagger_data.get("paths", {})

    for path, methods in paths.items():
        for method, details in methods.items():
            if method.upper() not in ["GET", "POST", "PUT", "DELETE", "PATCH"]:
                continue

            parameters = {}

            # Parse URL and Query parameters
            for param in details.get("parameters", []):
                param_name = param.get("name", "unknown")
                param_schema = param.get("schema", {})
                
                # Resolve if there is a $ref in parameter schema
                if "$ref" in param_schema:
                    param_schema = resolve_ref(param_schema["$ref"], swagger_data)

                parameters[param_name] = {
                    "in": param.get("in", "query"),
                    "required": param.get("required", False),
                    "type": param_schema.get("type", "string"),
                    "example": param.get("example", param_schema.get("example", ""))
                }

            # Parse Request body (OpenAPI 3.x support) — with $ref resolution
            request_body = details.get("requestBody", {})
            if request_body:
                content = request_body.get("content", {})
                json_content = content.get("application/json", {})
                json_schema = json_content.get("schema", {})
                
                # Resolve if the schema itself is a $ref (e.g. OtpForm, ProductQuantity)
                json_schema = resolve_schema(json_schema, swagger_data)

                props = json_schema.get("properties", {})
                required_fields = json_schema.get("required", [])
                
                for prop_name, prop_details in props.items():
                    # Resolve nested $ref's as well
                    if isinstance(prop_details, dict) and "$ref" in prop_details:
                        prop_details = resolve_ref(prop_details["$ref"], swagger_data)

                    parameters[prop_name] = {
                        "in": "body",
                        "required": prop_name in required_fields,
                        "type": prop_details.get("type", "string") if isinstance(prop_details, dict) else "string",
                        "example": prop_details.get("example", "") if isinstance(prop_details, dict) else ""
                    }

            endpoints.append(Endpoint(
                path=path,
                full_url=base_url + path,
                method=method.upper(),
                summary=details.get("summary", "No description provided"),
                parameters=parameters,
                tags=details.get("tags", [])
            ))

    print(f"[+] Parsed {len(endpoints)} endpoints successfully.")
    return endpoints

def format_for_llm(endpoints: list[Endpoint]) -> str:
    """Formats the extracted endpoint models into a prompt-friendly string."""
    formatted_lines = []
    for endpoint in endpoints:
        param_list = [
            f"{key}({val['in']}{'*' if val['required'] else ''})"
            for key, val in endpoint.parameters.items()
        ]
        params_str = ", ".join(param_list)
        
        formatted_lines.append(
            f"{endpoint.method} {endpoint.path} | {endpoint.summary} | params: [{params_str}]"
        )
        
    return "\n".join(formatted_lines)