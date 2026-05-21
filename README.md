# 🔐 OmniSeek Agent

An autonomous, LLM-powered **Business Logic Vulnerability Scanner** designed to discover, hypothesize, and test REST API endpoints for security flaws without manual intervention. OmniSeek uses a local LLM (Ollama) combined with rule-based heuristics to autonomously map out APIs, forge specialized payloads, and validate deep logical vulnerabilities.

---

## 🚀 Key Capabilities

*   **Autonomous API Mapping:** Discovers endpoints automatically via Swagger/OpenAPI specifications.
*   **Context-Aware Test Users:** Creates separate attacker and victim accounts automatically to build valid multi-user testing context.
*   **LLM Hypothesis Generation:** Uses a local LLM to study the endpoint schema and formulate targeted attack vectors (IDOR, Price Manipulation, Privilege Escalation, etc.).
*   **State-Aware Fuzzing:** Operates sequentially using an endpoint workflow graph to carry over values (e.g., product IDs, tokens) into subsequent steps.
*   **Hybrid Evaluation Engine:** Combines fast, deterministic rule checks with deep LLM reasoning to confirm findings while avoiding false positives.
*   **Vulnerability Database & Reporting:** Automatically logs every test case to a local SQLite database and generates detailed Markdown reports.

---

## 📐 Execution Flow

The following diagram illustrates how OmniSeek orchestrates a full testing lifecycle:

```mermaid
graph TD
    A[Target API & Swagger JSON] --> B[Swagger Parser]
    B --> C[Endpoint Workflow Graph]
    C --> D[Auth Manager - Create Attacker & Victim Users]
    D --> E[Orchestrator Agent Loop]
    E --> F[LLM Planner - Hypothesis & Payload Generation]
    F --> G[Fuzzer - Execute HTTP Requests]
    G --> H[Hybrid Evaluator - Rule Heuristics + LLM Verification]
    H --> I[Vulnerability DB SQLite & Markdown Reports]
```

---

## 📂 Architecture & Directory Structure

```
├── main.py                    # CLI entrypoint and configuration parser
├── agent.py                   # Alias for Orchestrator to expose OmniSeekAgent
├── juiceshop-swagger.json     # Sample Swagger file for OWASP Juice Shop
├── requirements.txt           # Project Python dependencies
│
├── core/
│   ├── orchestrator.py        # Core agent lifecycle loop and state machine
│   ├── planner.py             # LLM Prompt construction and attack strategy planner
│   ├── evaluator.py           # Hybrid evaluation engine (rules + LLM validator)
│   ├── llm.py                 # local Ollama API wrapper & client interface
│   ├── models.py              # Pydantic data schemas (Hypothesis, Finding, etc.)
│   └── prompts.py             # Curated system prompts for Planner and Evaluator
│
└── tools/
    ├── swagger_parser.py      # Extracts paths, methods, parameters, and tags from Swagger
    ├── graph_builder.py       # Constructs dependency graphs between API endpoints
    ├── auth_manager.py        # Automates registration and login of test users
    ├── fuzzer.py              # Builds and executes HTTP requests using HTTPX
    └── reporter.py            # SQLite database logger and Markdown reporter
```

---

## 🛠️ Requirements & Setup

### Prerequisites

1. **Python 3.10+** installed on your system.
2. **[Ollama](https://ollama.ai)** running locally with your chosen model. For example, to pull the default model:
   ```bash
   ollama pull llama3.2:3b
   ```

### Setup

Clone this repository, navigate to the directory, and prepare your virtual environment:

```bash
# Create virtual environment
python -m venv venv

# Activate virtual environment
# On macOS/Linux:
source venv/bin/activate
# On Windows:
# .\venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

---

## 💡 CLI Usage Reference

You can configure OmniSeek via several command-line flags. Below is the full parameters reference:

| Flag | Shorthand | Default | Description |
|---|---|---|---|
| `--target` | `-t` | *Required* | The base URL of the target application (e.g. `http://localhost:3000`). |
| `--swagger` | `-s` | `None` | Path or URL to the Swagger/OpenAPI JSON specification (auto-discovered if omitted). |
| `--token` | `-k` | `None` | Pre-existing JWT token to bypass autonomous user creation (forces single-user mode). |
| `--model` | `-m` | `llama3.2:3b` | Specify the local Ollama model to use for planning and evaluation. |

### Common Scenarios

#### 1. Full Autonomous Mode (Recommended)
Automatically parses the Swagger schema, registers both attacker & victim accounts, constructs the API graph, and executes the scanning loop:
```bash
python main.py --target http://localhost:3000 --swagger juiceshop-swagger.json
```

#### 2. Using a Specific Ollama Model
Run planning and evaluations on an alternative local model (e.g., `qwen2.5:3b`):
```bash
python main.py --target http://localhost:3000 --swagger juiceshop-swagger.json --model qwen2.5:3b
```

#### 3. Authorized Mode (Single User Session)
Directly scan an application using a manually provided JWT authorization token:
```bash
python main.py --target http://localhost:3000 --swagger juiceshop-swagger.json --token eyJhbGciOiJIUzI1NiIsIn...
```

---

## 🧪 Supported Vulnerabilities & Test Strategies

OmniSeek analyzes REST endpoints specifically looking for **business logic issues** that standard vulnerability scanners overlook:

| Vulnerability Type | Detection Strategy |
|---|---|
| **IDOR / BOLA** | Formulates payloads with victim-owned IDs or resource tags, then requests them using the attacker's authorization token to test authorization boundaries. |
| **Privilege Escalation** | Targets administrative endpoints using regular user credentials, checking for authorization bypasses. |
| **Price Manipulation** | Alters monetary parameters (`price`, `total`, `discount`) to zero/negative values or injects absurdly high quantities. |
| **Mass Assignment** | Injects administrative or privileged metadata parameters (e.g. `role: admin`, `isAdmin: true`) during registration or profile updates. |
| **Coupon Abuse** | Applies the same promotion code multiple times within a single cart transaction, or alters coupon values. |
| **Workflow Bypass** | Skips sequential checkout procedures, changes state variables out of order, or checks out items on behalf of other accounts. |

---

## 📊 Outputs & Reports

*   **SQLite Database Logs:** All hypotheses, payloads, HTTP responses, and evaluation reports are stored persistently in `data/experiments.db` for auditability.
*   **Markdown Security Reports:** Saved upon scan completion to `reports/report_<timestamp>.md`. These reports include:
    *   **Risk Summary** categorizing findings by severity (Critical 🚨, High 🔴, Medium 🟡).
    *   **Confirmed Findings** with exact request methods, URLs, payloads, HTTP status responses, and LLM reasoning.
    *   **False Positives Avoided** highlighting unconfirmed tests for full auditing transparency.
