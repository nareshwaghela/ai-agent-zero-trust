"""Signed credentials and replay protection; no model-controlled trust inputs."""
import logging
import json
import time
import uuid
from typing import Protocol

import jwt
import redis
from fastapi import HTTPException

ISSUER = "agent-identity-service"
ASSERTION_AUDIENCE = "agent-token-endpoint"
TOKEN_AUDIENCE = "protected-agent-api"
ASSERTION_TTL = 30
TOKEN_TTL = 45
ASSERTION_TYPE = "agent-assertion+jwt"
ACCESS_TYPE = "agent-access+jwt"
MAX_TOKEN_SIZE = 8192
logger = logging.getLogger("agent-security")


def audit(event: str, **fields):
    logger.info(json.dumps({"timestamp": int(time.time()), "event": event, **fields}))


class ReplayStore(Protocol):
    def consume(self, namespace: str, token_id: str, expires_at: int) -> bool: ...


class RedisReplayStore:
    def __init__(self, url: str, prefix: str = "agent-security:v1"):
        self.client = redis.Redis.from_url(
            url, socket_timeout=2, socket_connect_timeout=2,
            retry_on_timeout=False,
        )
        self.prefix = prefix

    def consume(self, namespace: str, token_id: str, expires_at: int) -> bool:
        # Expire *after* JWT validity; never remove the marker early.
        ttl = max(1, expires_at - int(time.time()) + 2)
        try:
            return bool(self.client.set(
                f"{self.prefix}:{namespace}:{token_id}", "used", nx=True, ex=ttl
            ))
        except redis.RedisError as exc:
            audit("replay_store_unavailable")
            raise HTTPException(503, "Security service unavailable") from exc


def consume_once(store: ReplayStore, namespace: str, claims: dict):
    if claims["exp"] <= time.time():
        raise HTTPException(401, "Expired credential")
    if not store.consume(namespace, claims["jti"], claims["exp"]):
        audit("replay_detected", namespace=namespace, token_id=claims["jti"])
        raise HTTPException(401, "Credential already used")


def sign(private_key, subject: str, scope: str, *, assertion: bool,
         tenant: str | None = None) -> str:
    now = int(time.time())
    claims = {
        "iss": subject if assertion else ISSUER,
        "sub": subject,
        "aud": ASSERTION_AUDIENCE if assertion else TOKEN_AUDIENCE,
        "scope": scope,
        "iat": now,
        "exp": now + (ASSERTION_TTL if assertion else TOKEN_TTL),
        "jti": str(uuid.uuid4()),
    }
    if not assertion:
        claims["tenant_id"] = tenant
    return jwt.encode(claims, private_key, algorithm="EdDSA",
                      headers={"typ": ASSERTION_TYPE if assertion else ACCESS_TYPE})


def verify(token: str, public_key, *, issuer: str, assertion: bool) -> dict:
    expected_type = ASSERTION_TYPE if assertion else ACCESS_TYPE
    required = ["iss", "sub", "aud", "iat", "exp", "jti", "scope"]
    if not assertion:
        required.append("tenant_id")
    try:
        if len(token) > MAX_TOKEN_SIZE:
            raise ValueError("Oversized JWT")
        header = jwt.get_unverified_header(token)
        if header.get("typ") != expected_type or header.get("alg") != "EdDSA":
            raise ValueError("Wrong token type or algorithm")
        # No attacker-selected remote keys, embedded keys, or critical extensions.
        if set(header) - {"typ", "alg"}:
            raise ValueError("Unexpected JOSE header")
        claims = jwt.decode(
            token, public_key, algorithms=["EdDSA"], issuer=issuer,
            audience=ASSERTION_AUDIENCE if assertion else TOKEN_AUDIENCE,
            options={"require": required, "strict_aud": True},
        )
        for field in ("iss", "sub", "aud", "scope", "jti"):
            if not isinstance(claims[field], str) or not claims[field]:
                raise ValueError("Invalid claim type")
        if not assertion and (
            not isinstance(claims["tenant_id"], str) or not claims["tenant_id"]
        ):
            raise ValueError("Invalid tenant")
        if type(claims["iat"]) is not int or type(claims["exp"]) is not int:
            raise ValueError("Invalid dates")
        if not 0 < claims["exp"] - claims["iat"] <= (
            ASSERTION_TTL if assertion else TOKEN_TTL
        ):
            raise ValueError("Invalid lifetime")
        if str(uuid.UUID(claims["jti"])) != claims["jti"]:
            raise ValueError("Invalid token identifier")
        return claims
    except (jwt.PyJWTError, ValueError, TypeError, OverflowError) as exc:
        audit("invalid_credential")
        raise HTTPException(401, "Invalid or expired credential") from exc
