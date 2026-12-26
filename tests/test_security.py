import time
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError

from agent_zero_trust.security import (
    sign, RedisReplayStore, ACCESS_TYPE, TOKEN_AUDIENCE, ISSUER
)
from agent_zero_trust.server import Agent, create_app


class MemoryReplayStore:
    """Test double only; atomic within one process."""
    def __init__(self):
        self.markers = {}
        self.lock = threading.Lock()

    def consume(self, namespace, token_id, expires_at):
        key = (namespace, token_id)
        with self.lock:
            if self.markers.get(key, 0) > time.time():
                return False
            self.markers[key] = expires_at + 2
            return True


@pytest.fixture
def context():
    issuer = Ed25519PrivateKey.generate()
    private = Ed25519PrivateKey.generate()
    agents = {"research-agent-001": Agent("engineering", {"documents:read"},
                                        private.public_key())}
    replay = MemoryReplayStore()
    with TestClient(create_app(issuer, agents, replay)) as client:
        yield client, issuer, private, agents, replay


SUBJECT = "research-agent-001"
DOCS = "/tenants/engineering/documents"


def assertion(ctx, scope="documents:read"):
    return sign(ctx[2], SUBJECT, scope, assertion=True)


def issue(ctx, encoded=None):
    return ctx[0].post("/auth/token", json={"assertion": encoded or assertion(ctx)})


def token(ctx):
    result = issue(ctx)
    assert result.status_code == 200
    assert result.headers["cache-control"] == "no-store"
    return result.json()["access_token"]


def hdr(encoded):
    return {"Authorization": f"Bearer {encoded}"}


def access(ctx, **overrides):
    now = int(time.time())
    claims = {"iss": ISSUER, "sub": SUBJECT, "aud": TOKEN_AUDIENCE,
              "iat": now, "exp": now + 45, "jti": str(uuid.uuid4()),
              "scope": "documents:read", "tenant_id": "engineering"}
    claims.update(overrides)
    return jwt.encode(claims, ctx[1], algorithm="EdDSA", headers={"typ": ACCESS_TYPE})


def test_authorized_access(context):
    response = context[0].get(DOCS, headers=hdr(token(context)))
    assert response.status_code == 200
    assert list(response.json()["documents"]) == ["doc-001"]


def test_missing_token(context):
    assert context[0].get(DOCS).status_code == 401


def test_scope_denied(context):
    assert issue(context, assertion(context, "documents:delete")).status_code == 403


def test_cross_tenant(context):
    assert context[0].get("/tenants/finance/documents",
                          headers=hdr(token(context))).status_code == 403


def test_delete_denied(context):
    assert context[0].delete(DOCS + "/doc-001", headers=hdr(token(context))).status_code == 403


def test_access_replay(context):
    headers = hdr(token(context))
    assert context[0].get(DOCS, headers=headers).status_code == 200
    assert context[0].get(DOCS, headers=headers).status_code == 401


def test_assertion_replay(context):
    encoded = assertion(context)
    assert issue(context, encoded).status_code == 200
    assert issue(context, encoded).status_code == 401


def test_concurrent_replay_one_winner(context):
    headers = hdr(token(context))
    with ThreadPoolExecutor(max_workers=8) as pool:
        codes = list(pool.map(lambda _: context[0].get(DOCS, headers=headers).status_code,
                              range(16)))
    assert codes.count(200) == 1
    assert codes.count(401) == 15


def test_forged_signature(context):
    forged = sign(context[2], SUBJECT, "documents:read", assertion=False,
                  tenant="engineering")
    assert context[0].get(DOCS, headers=hdr(forged)).status_code == 401


def test_expired(context):
    now = int(time.time())
    assert context[0].get(DOCS, headers=hdr(access(context, iat=now-50,
                                                exp=now-5))).status_code == 401


@pytest.mark.parametrize("overrides", [
    {"aud": "wrong-audience"}, {"iss": "wrong-issuer"},
    {"sub": "unknown-agent"}, {"jti": "not-a-uuid"},
    {"scope": ["documents:read"]}, {"tenant_id": ["engineering"]},
    {"iat": "0"}, {"exp": "9999999999"}, {"aud": [TOKEN_AUDIENCE]},
])
def test_invalid_claims(context, overrides):
    assert context[0].get(DOCS, headers=hdr(access(context, **overrides))).status_code == 401


def test_future_issued_at(context):
    now = int(time.time())
    assert context[0].get(DOCS, headers=hdr(access(context, iat=now+60,
                                                exp=now+90))).status_code == 401


def test_token_type_confusion(context):
    assert context[0].get(DOCS, headers=hdr(assertion(context))).status_code == 401
    assert issue(context, token(context)).status_code == 401


def test_unsigned_token(context):
    unsigned = jwt.encode({"sub": SUBJECT}, key="", algorithm="none")
    assert context[0].get(DOCS, headers=hdr(unsigned)).status_code == 401


def test_revocation(context):
    encoded = token(context)
    context[3][SUBJECT].active = False
    assert context[0].get(DOCS, headers=hdr(encoded)).status_code == 401
    assert issue(context).status_code == 401


def test_scope_removed(context):
    encoded = token(context)
    context[3][SUBJECT].scopes.clear()
    assert context[0].get(DOCS, headers=hdr(encoded)).status_code == 403


def test_redis_failure_closed(context, monkeypatch):
    store = RedisReplayStore("redis://127.0.0.1:6379/0")
    def fail(*args, **kwargs):
        raise ConnectionError("simulated outage")
    monkeypatch.setattr(store.client, "set", fail)
    with TestClient(create_app(context[1], context[3], store)) as client:
        assert client.post("/auth/token", json={"assertion": assertion(context)}).status_code == 503
        assert client.get(DOCS, headers=hdr(token(context))).status_code == 503


def test_redis_adapter_uses_atomic_set(context, monkeypatch):
    store = RedisReplayStore("redis://127.0.0.1:6379/0")
    calls = []
    def fake_set(*args, **kwargs):
        calls.append((args, kwargs))
        return len(calls) == 1
    monkeypatch.setattr(store.client, "set", fake_set)
    expiration = int(time.time()) + 45
    assert store.consume("access", "abc", expiration)
    assert not store.consume("access", "abc", expiration)
    assert calls[0][0] == ("agent-security:v1:access:abc", "used")
    assert calls[0][1]["nx"] is True
    assert 45 <= calls[0][1]["ex"] <= 47


def test_invalid_assertion_signature(context):
    wrong = Ed25519PrivateKey.generate()
    forged = sign(wrong, SUBJECT, "documents:read", assertion=True)
    assert issue(context, forged).status_code == 401
