"""Opt in with TEST_REDIS_URL, using a unique prefix to avoid touching other data."""
import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest

from agent_zero_trust.security import RedisReplayStore


@pytest.fixture
def store():
    url = os.getenv("TEST_REDIS_URL")
    if not url:
        pytest.skip("Set TEST_REDIS_URL to run live Redis integration tests")
    result = RedisReplayStore(url, prefix=f"agent-test:{uuid.uuid4()}")
    assert result.client.ping()
    yield result
    for key in result.client.scan_iter(match=result.prefix + ":*"):
        result.client.delete(key)
    result.client.close()


def test_live_atomic_replay(store):
    expiry = int(time.time()) + 15
    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(lambda _: store.consume("access", "same", expiry),
                                range(32)))
    assert sum(results) == 1
    assert store.client.ttl(store.prefix + ":access:same") > 0


def test_live_namespace_separation(store):
    expiry = int(time.time()) + 10
    assert store.consume("assertion:a", "same", expiry)
    assert store.consume("access", "same", expiry)
    assert not store.consume("assertion:a", "same", expiry)


def test_live_gateway_replay(store):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from fastapi.testclient import TestClient
    from agent_zero_trust.security import sign
    from agent_zero_trust.server import Agent, create_app

    issuer, agent = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    subject = "research-agent-001"
    agents = {subject: Agent("engineering", {"documents:read"}, agent.public_key())}
    with TestClient(create_app(issuer, agents, store)) as client:
        assertion = sign(agent, subject, "documents:read", assertion=True)
        first = client.post("/auth/token", json={"assertion": assertion})
        assert first.status_code == 200
        assert client.post("/auth/token", json={"assertion": assertion}).status_code == 401
        headers = {"Authorization": "Bearer " + first.json()["access_token"]}
        path = "/tenants/engineering/documents"
        with ThreadPoolExecutor(max_workers=8) as pool:
            codes = list(pool.map(lambda _: client.get(path, headers=headers).status_code,
                                  range(16)))
        assert codes.count(200) == 1
        assert codes.count(401) == 15
