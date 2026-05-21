import argparse
from agent import OmniSeekAgent

def main():
    parser = argparse.ArgumentParser(
        description="OmniSeek — Autonomous Business Logic Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Autonomous mode (2 users automatically created):
  python main.py --target http://localhost:8888

  # With manual token:
  python main.py --target http://localhost:8888 --token eyJhbGci...

  # From Swagger file:
  python main.py --target http://localhost:8888 --swagger crapi-swagger.json
        """
    )

    parser.add_argument(
        "--target", "-t",
        required=True,
        help="Target base URL (e.g., http://localhost:8888)"
    )
    parser.add_argument(
        "--swagger", "-s",
        default=None,
        help="Swagger/OpenAPI URL or file path (auto-discovered if not provided)"
    )
    parser.add_argument(
        "--token", "-k",
        default=None,
        help="JWT auth token (auto-created if not provided)"
    )
    parser.add_argument(
        "--model", "-m",
        default=None,
        help="Ollama model name (default: llama3.2:3b)"
    )

    args = parser.parse_args()

    if args.model:
        import core.llm as llm_module
        llm_module.MODEL_NAME = args.model

    print("\n[*] Initializing OmniSeek Agent...\n")

    agent = OmniSeekAgent(
        base_url=args.target,
        auth_token=args.token,
        swagger_url=args.swagger
    )

    agent.run()

if __name__ == "__main__":
    main()