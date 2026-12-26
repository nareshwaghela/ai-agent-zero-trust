"""Trusted runtime client: the model receives tool results, not secrets."""
import argparse
import os
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .security import sign


class SecureAgentClient:
    def __init__(self, base_url=None, key_path=None):
        base_url = base_url or os.getenv("API_URL", "http://127.0.0.1:8000")
        parsed = urlsplit(base_url)
        if parsed.scheme != "https" and not (
            parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
        ):
            raise ValueError("HTTPS required except for loopback development")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Invalid API URL")
        self.agent_id = "research-agent-001"
        key = serialization.load_pem_private_key(
            Path(key_path or os.getenv("AGENT_KEY_PATH",
              "keys/client/research-agent_private.pem")).read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Expected Ed25519 agent key")
        self.private_key = key
        self.http = httpx.Client(base_url=base_url, timeout=10, follow_redirects=False,
                                 trust_env=False)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.http.close()

    def get_access_token(self, scope):
        assertion = sign(self.private_key, self.agent_id, scope, assertion=True)
        response = self.http.post("/auth/token", json={"assertion": assertion})
        response.raise_for_status()
        return response.json()["access_token"]

    def read_documents(self):
        token = self.get_access_token("documents:read")
        response = self.http.get("/tenants/engineering/documents",
                                 headers={"Authorization": f"Bearer {token}"})
        response.raise_for_status()
        return response.json()

    def execute_tool(self, tool):
        # Allowlist operation and fixed tenant; no arbitrary URLs or arguments.
        if tool != "read_documents":
            return {"status": "denied", "reason": "Tool is not authorized"}
        return self.read_documents()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", default="read_documents")
    args = parser.parse_args()
    with SecureAgentClient() as client:
        print(client.execute_tool(args.tool))


if __name__ == "__main__":
    main()
