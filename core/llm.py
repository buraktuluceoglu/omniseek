import json
import re
import ollama

# Lightweight model for testing: "llama3.2:1b" | For full power: "llama3" or "mistral"
MODEL_NAME = "llama3.2:3b"


def extract_json(text: str) -> dict | None:
    """
    Robust function to extract clean JSON from LLM output.
    Tolerates common mistakes made by Llama3:
    - JavaScript style comments (// comment)
    - Trailing commas ({"key": "val",})
    - Truncated JSON output
    """
    clean = text.strip().replace("```json", "").replace("```", "").strip()
    clean = re.sub(r'//[^\n]*', '', clean)
    clean = re.sub(r',\s*([}\]])', r'\1', clean)

    depth = 0
    start = clean.find("{")
    if start == -1:
        return None

    end = start
    for i, ch in enumerate(clean[start:], start):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end = i + 1
                break

    if end <= start:
        fragment = clean[start:]
        open_braces = fragment.count("{") - fragment.count("}")
        if open_braces > 0:
            fragment = fragment.rstrip().rstrip(",") + ("}" * open_braces)
            fragment = re.sub(r',\s*([}\]])', r'\1', fragment)
            try:
                return json.loads(fragment)
            except json.JSONDecodeError:
                return None
        return None

    try:
        return json.loads(clean[start:end])
    except json.JSONDecodeError:
        return None

class LLMClient:
    def __init__(self):
        # Since agent.py manages the state itself, we don't need to keep history here.
        # We are only here for error handling and connection.
        pass

    def ask(self, system_prompt: str, user_message: str) -> str:
        """
        Asks the LLM with a fresh context each time.
        History management is handled at the upper layer (agent.py).
        """
        # We create the messages from scratch in each call so that System Prompts do not mix
        messages = [
            {
                "role": "system",
                "content": system_prompt
            },
            {
                "role": "user",
                "content": user_message
            }
        ]

        try:
            # Wider context window for larger models
            num_ctx = 4096 if any(m in MODEL_NAME for m in ["7b", "8b", "13b", "mistral"]) else 2048
            response = ollama.chat(
                model=MODEL_NAME,
                messages=messages,
                format="json",  # Ollama JSON mode — enforces pure JSON output
                options={
                    "temperature": 0.1,
                    "num_ctx": num_ctx
                }
            )

            return response['message']['content']

        except Exception as e:
            print(f"[-] Ollama API Error: {e}")
            return ""

    def reset(self):
        """
        Since we transitioned to a stateless architecture, this function is no longer needed,
        but we leave it as a dummy function to prevent errors for calls in agent.py (self.llm.reset()).
        """
        pass