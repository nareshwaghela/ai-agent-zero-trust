"""Application factory: explicit key provisioning, no credentials generated at startup."""
import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi import FastAPI, Header, HTTPException, Response
from pydantic import BaseModel, Field

from .security import (
    ISSUER, TOKEN_TTL, MAX_TOKEN_SIZE, ReplayStore, RedisReplayStore,
    audit, consume_once, sign, verify,
)


@dataclass
class Agent:
    tenant_id: str
    scopes: set[str]
    public_key: Ed25519PublicKey
    active: bool = True


def create_app(issuer_key: Ed25519PrivateKey, agents: dict[str, Agent],
               replay: ReplayStore) -> FastAPI:
    app = FastAPI(title="AI Agent Zero-Trust Gateway", version="1.0.0")
    issuer_public = issuer_key.public_key()
    documents = {
        "engineering": {"doc-001": {"title": "Engineering Architecture",
                                    "content": "Sample technical documentation."}},
        "finance": {"doc-002": {"title": "Financial Records",
                                "content": "Sample restricted information."}},
    }

    def active_agent(agent_id: str) -> Agent:
        agent = agents.get(agent_id)
        if agent is None or not agent.active:
            audit("identity_denied")
            raise HTTPException(401, "Unknown or inactive agent")
        return agent

    def authorize(authorization: str | None, scope: str, tenant: str):
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise HTTPException(401, "Bearer token required",
                                headers={"WWW-Authenticate": "Bearer"})
        claims = verify(token, issuer_public, issuer=ISSUER, assertion=False)
        agent = active_agent(claims["sub"])
        if (claims["scope"] != scope or scope not in agent.scopes
                or claims["tenant_id"] != tenant or agent.tenant_id != tenant):
            audit("authorization_denied", agent_id=claims["sub"], scope=scope)
            raise HTTPException(403, "Permission denied")
        consume_once(replay, "access", claims)
        audit("authorization_granted", agent_id=claims["sub"], tenant=tenant,
              scope=scope, token_id=claims["jti"])
        return claims

    class TokenRequest(BaseModel):
        assertion: str = Field(min_length=1, max_length=MAX_TOKEN_SIZE)

    @app.get("/health")
    def health():
        return {"status": "live"}  # Liveness only, not a Redis readiness check.

    @app.post("/auth/token")
    def issue_token(request: TokenRequest, response: Response):
        try:
            # Unverified subject is used only as a lookup key.
            subject = jwt.decode(request.assertion,
                                 options={"verify_signature": False}).get("sub")
            if not isinstance(subject, str) or len(subject) > 128:
                raise ValueError("Invalid subject")
        except (jwt.PyJWTError, ValueError, TypeError) as exc:
            raise HTTPException(401, "Invalid authentication assertion") from exc
        agent = active_agent(subject)
        claims = verify(request.assertion, agent.public_key,
                        issuer=subject, assertion=True)
        if claims["sub"] != subject:
            raise HTTPException(401, "Identity mismatch")
        if claims["scope"] not in agent.scopes:
            audit("scope_denied", agent_id=subject)
            raise HTTPException(403, "Requested permission denied")
        consume_once(replay, f"assertion:{subject}", claims)
        token = sign(issuer_key, subject, claims["scope"], assertion=False,
                     tenant=agent.tenant_id)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        audit("token_issued", agent_id=subject, scope=claims["scope"])
        return {"access_token": token, "token_type": "Bearer", "expires_in": TOKEN_TTL}

    @app.get("/tenants/{tenant}/documents")
    def read_documents(tenant: str, response: Response,
                       authorization: str | None = Header(default=None)):
        claims = authorize(authorization, "documents:read", tenant)
        response.headers["Cache-Control"] = "no-store"
        return {"agent_id": claims["sub"], "tenant_id": tenant,
                "documents": documents.get(tenant, {})}

    @app.delete("/tenants/{tenant}/documents/{document_id}")
    def delete_document(tenant: str, document_id: str,
                        authorization: str | None = Header(default=None)):
        claims = authorize(authorization, "documents:delete", tenant)
        # Demo data only; production needs transactional storage and approval.
        removed = documents.get(tenant, {}).pop(document_id, None)
        if removed is None:
            raise HTTPException(404, "Document not found")
        audit("document_deleted", agent_id=claims["sub"], tenant=tenant,
              document_id=document_id)
        return {"status": "deleted", "document_id": document_id}

    return app


def build_app() -> FastAPI:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    key_dir = Path(os.getenv("SERVER_KEY_DIR", "keys/server"))
    private = serialization.load_pem_private_key(
        (key_dir / "issuer_private.pem").read_bytes(), password=None)
    if not isinstance(private, Ed25519PrivateKey):
        raise ValueError("Issuer key must be Ed25519")
    data = json.loads((key_dir / "agents.json").read_text())
    agents = {}
    for agent_id, record in data.items():
        public = serialization.load_pem_public_key(
            (key_dir / record["public_key"]).read_bytes())
        if not isinstance(public, Ed25519PublicKey):
            raise ValueError("Agent key must be Ed25519")
        agents[agent_id] = Agent(record["tenant_id"], set(record["scopes"]),
                                 public, record["active"])
    return create_app(private, agents, RedisReplayStore(
        os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")))
