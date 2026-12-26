# AI Agent Zero-Trust Authentication

Companion repository for **AI Agents Need Their Own Identity: Building a Zero-Trust Authentication Layer in 2027**, by Naresh Waghela.

A Python teaching reference for independently authenticated AI workloads, scoped authorization, tenant isolation and single-use credentials. No LLM API key or external model is required: the model boundary is demonstrated with an allowlisted tool wrapper.

**Educational demonstration, not a production identity provider, complete OAuth/MCP implementation, or audited security product.** See [architecture and threat model](docs/architecture.md) and [test evidence](docs/verification.md).

## Quick start

Requires Python 3.12 (the tested version), Docker with Compose for the container route, and Git only if publishing your own repository.

```bash
python -m venv .venv
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python scripts/generate_keys.py
```

The provisioning script creates separate server and client directories and refuses to overwrite keys. Do not commit them. On Linux set the container's UID/GID to match the key owner (defaults to 1000/1000); on other platforms verify the read-only bind mount is readable by the container user.

```bash
export HOST_UID=$(id -u) HOST_GID=$(id -g)
docker compose up --build -d
docker compose logs -f api
# In another terminal, with venv activated:
python -m agent_zero_trust.client
python -m agent_zero_trust.client --tool delete_documents
```

API docs: http://127.0.0.1:8000/docs. The API binds only to host loopback; no Redis port is exposed by Compose.

Expected allowed response includes `research-agent-001`, tenant `engineering`, and sample document `doc-001`. The unauthorized tool returns `{"status":"denied","reason":"Tool is not authorized"}`.

Stop containers with `docker compose down`. Avoid deleting the Redis volume while credentials are still valid: dropping replay state can permit re-use.

### Run without Docker

Start a trusted local Redis server on 127.0.0.1:6379. Then:

```bash
export REDIS_URL=redis://127.0.0.1:6379/0
python -m uvicorn agent_zero_trust.server:build_app --factory --host 127.0.0.1 --port 8000
```

Run the client from another terminal. HTTP is allowed only for local development. The client requires HTTPS elsewhere, refuses redirects, and does not trust environment proxies. Do not expose this example directly to remote traffic.

## Run the tests

```bash
python -m pytest -q
# Live Redis integration (with a separately running Redis):
TEST_REDIS_URL=redis://127.0.0.1:6379/0 python -m pytest -q
```

The default suite uses an atomic in-process test double for most cases; adapter tests verify the Redis command and simulate failure. Live tests use a unique prefix and clean up only their own test keys. GitHub Actions provisions a dedicated Redis container and runs both suites on pushes and pull requests. See [verification notes](docs/verification.md) for what was actually executed.

## Benchmark

With the API running:
```bash
python -m scripts.benchmark --requests 100 --warmup 10 --output benchmark-results.json
```

Each measured iteration signs an assertion, exchanges it for a token, and reads a sample document. P50/P95/P99 are nearest-rank percentiles. Sequential operations per second is not concurrent throughput. Do not compare results across hosts without controlling variables.

## API reference

| Method | Path | Requirement |
|---|---|---|
| GET | /health | Liveness only, not readiness |
| POST | /auth/token | Valid signed 30-second assertion, unused identifier, registered active agent and permitted scope |
| GET | /tenants/{tenant}/documents | 45-second single-use bearer credential with matching tenant and documents:read |
| DELETE | /tenants/{tenant}/documents/{document_id} | Same checks with documents:delete; not granted to default agent |

JWTs contain a unique UUID, explicit audience and issuer, scope, token type, issued and expiry times; access tokens also contain a server-derived tenant. The implementation does not use a claim or header supplied by the model as an authority.

- 401: invalid, expired, reused or inactive credentials.
- 403: valid identity lacks the requested permission or tenant.
- 503: replay store unavailable; fail closed.
- 422: malformed request body.

## Layout

```
agent_zero_trust/   # Server, cryptography, client, Redis adapter
scripts/           # Key provisioning and sequential benchmark
tests/             # Security and Redis integration tests
docs/              # Architecture, limitations, observed verification
.github/workflows/ # CI with a separate Redis service
compose.yaml       # Loopback-only development stack
Dockerfile         # Non-root API container
```

## Publish to GitHub

Create an empty repository (suggested name: `ai-agent-zero-trust`), review the source, decide on a license, and run:

```bash
git init
git add .
git status --short
git commit -m "Add zero-trust AI agent identity reference implementation"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/ai-agent-zero-trust.git
git push -u origin main
```

No license was selected on the author's behalf; choose one explicitly before inviting others to reuse the code. This archive does not create or publish a remote repository.

## References

- [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final)
- [RFC 8725, JWT Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [RFC 8032, EdDSA](https://www.rfc-editor.org/rfc/rfc8032)
- [Redis SET](https://redis.io/docs/latest/commands/set/)
- [RFC 9449, DPoP](https://www.rfc-editor.org/rfc/rfc9449)
- [SPIFFE](https://spiffe.io/)
