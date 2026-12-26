# Verification report

Date: 2026-12-26. Local execution environment: Python 3.12.16, Linux x86_64, FastAPI 0.141.1, PyJWT 2.13.0, cryptography 50.0.0, redis-py 8.2.1, pytest 9.2.0 and a real standalone Redis server 6.2.14 obtained via the redislite package. Redislite is not a project dependency; Docker Compose and CI use the Redis 7 image.

## Observed results

```text
30 passed, 2 warnings in 2.06s
```

The suite includes 27 security/adapter tests and three live Redis tests. It exercised identity authentication, signature validation, expiry, replay (including concurrent access with only one successful request), scope and tenant rejection, revocation, token type confusion, altered claims, and fail-closed behavior during a simulated Redis outage. The live gateway replay test used the real Redis adapter.

The API was started using Uvicorn against local Redis and freshly generated Ed25519 keys. The client obtained an authorized document; its disallowed delete tool returned a denial. Structured authorization log events were observed. Python compilation and both YAML parse checks succeeded. The first smoke-check harness inherited a SOCKS proxy setting and failed to initialize HTTPX; rerunning with trust_env=False fixed the harness. The shipped client already disables environment proxies.

## Observed benchmark

100 sequential end-to-end operations after 10 warm-up iterations, with one HTTP client, loopback API and local Redis:

| Metric | Observed result |
|---|---:|
| Mean | 15.782 ms |
| P50 | 13.030 ms |
| P95 | 34.775 ms |
| P99 | 50.147 ms |
| Sequential operations/second | 63.35 |

Raw values: [benchmark-example.json](benchmark-example.json). This is a single local experiment, not a reproducible performance guarantee, production capacity estimate or concurrent load benchmark.

## Limitations

- Docker was not installed in the execution environment, so actual image build, Compose startup and the Redis 7 image were not exercised. Both YAML files parsed successfully; GitHub Actions has not been run remotely.
- Two non-failing upstream deprecation warnings came from AnyIO's pytest plugin and Starlette's TestClient HTTPX integration. Exact direct package versions are pinned to the observed versions; transitive dependencies are not locked.
- The smoke checks used local HTTP and a single Redis process with temporary state; TLS, authenticated Redis, durability, failover, clock skew, large-scale load and malicious infrastructure were not tested.
- No independent security audit or penetration test, full OAuth/MCP protocol conformance test, or external LLM integration was performed.
- The demo is educational and uses in-memory document and identity records. It is not production-ready.

Do not publish any private key generated during testing. The release archive contains source, documentation and setup instructions only.
