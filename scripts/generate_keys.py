"""Provision separate server and agent keys; never overwrite existing keys."""
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

root = Path("keys")


def write(path, content, mode=0o600):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as f:
        f.write(content)


def pem(key):
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def main():
    paths = [root / "server" / name for name in (
        "issuer_private.pem", "research-agent_public.pem", "agents.json")]
    paths.append(root / "client" / "research-agent_private.pem")
    if any(path.exists() for path in paths):
        raise SystemExit("Refusing to overwrite existing key files. Use a fresh directory.")
    for folder in (root / "server", root / "client"):
        folder.mkdir(parents=True, mode=0o700, exist_ok=True)
    issuer = Ed25519PrivateKey.generate()
    agent = Ed25519PrivateKey.generate()
    write(paths[0], pem(issuer))
    write(paths[1], agent.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo), 0o644)
    write(paths[2], json.dumps({"research-agent-001": {
        "tenant_id": "engineering", "scopes": ["documents:read", "reports:generate"],
        "public_key": "research-agent_public.pem", "active": True,
    }}, indent=2).encode())
    write(paths[3], pem(agent))
    print("Generated separate server and client keys (not for commit).")


if __name__ == "__main__":
    main()
