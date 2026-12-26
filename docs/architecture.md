# Architecture and threat model

## Trust boundary

```mermaid
flowchart TD
    H[Human task] --> M[Model: untrusted decision]
    M --> R[Trusted allowlisted runtime]
    R -->|Signed assertion| I[Identity issuer]
    I -->|Agent public key and scope| P[Identity registry]
    I -->|Consume assertion ID| C[(Redis replay markers)]
    I -->|45-second access JWT| R
    R -->|Bearer JWT| G[Authorization gateway]
    G -->|Current identity and tenant| P
    G -->|Consume access ID| C
    G -->|Allow only| D[Protected sample documents]
    G --> A[Structured audit events]
    I --> A
```

The model submits a name to the tool wrapper. It never sees the private keys, access token or raw HTTP client. The runtime and server must be isolated from any unrestricted code execution by the model. The demo combines issuer and gateway in one FastAPI process; separate them in a production deployment so the gateway holds only a verification key.

## Protocol sequence

```mermaid
sequenceDiagram
    participant R as Runtime
    participant I as Issuer
    participant C as Redis
    participant G as Gateway
    R->>I: Ed25519 assertion (30 s, scope, sub, aud, jti)
    I->>I: Verify key, claims, active identity and requested scope
    I->>C: SET assertion ID used NX EX ttl
    C-->>I: First use only
    I-->>R: Ed25519 access JWT (45 s, scope, tenant)
    R->>G: Bearer credential + resource request
    G->>G: Verify token and current actor/tenant/scope policy
    G->>C: SET access ID used NX EX ttl
    C-->>G: First use only
    G-->>R: Authorized document response
```

The example uses strict EdDSA algorithm selection, explicit JWT types, pinned local key lookup, separate audiences, strict claim types and UUID validation. Unverified claims are used only to select a registered key. Every accepted request rechecks current permissions. Redis NX with expiry creates a single atomic replay marker; failure returns 503. Markers expire after the corresponding credential. Denied scope/tenant requests do not consume an access token. A successful authorization consumes it before resource execution, so the token cannot be retried if the operation fails.

## Assets and threats

| Threat | Mitigation | Residual risk |
|---|---|---|
| Forged identity | Registered agent public key, fixed signature algorithm | Theft of signing key |
| JWT substitution | Distinct issuer/audience/type checks | Issuer compromise |
| Replay | Atomic Redis consumption for assertions and access | Redis state loss, eviction or partition |
| Cross-tenant request | Server-derived tenant and resource check | Downstream data queries must also enforce tenancy |
| Excess privilege | Exact scope and allowlisted tools | Authorized malicious action |
| Revocation | Current registry checked each request | In-memory registry changes do not propagate |
| Prompt injection | Independent runtime authorization | Exfiltration through legitimate tools |
| Stolen unused bearer token | 45-second expiry and single use | Attacker can win the first-use race |
| Retry after timeout | Credential cannot be used twice | Not an exactly-once business transaction |

## Production checklist (not implemented)

- Adopt a validated workload identity or OAuth/OIDC solution; use DPoP or mTLS sender-constrained tokens (this demo does neither).
- Separate service signing keys into a secrets manager or HSM; automate rotation, versioning and revocation. Store agent and issuer keys separately. Never mount agent private keys on the gateway.
- Enforce TLS, authenticated Redis with encrypted connections and restricted access, durable replay markers, no eviction and failover semantics. Ensure clocks are synchronized. Fail closed when replay state is uncertain.
- Use a persistent, shared identity registry, database-level tenant predicates, per-object and task-level authorization, and delegated user identity. Demo scopes are coarse; no report endpoint is implemented despite the example scope.
- Add approval for destructive operations bound to exact target/arguments, idempotency, transactional updates and rate limiting. Delete route is a policy demonstration, not a production workflow.
- Sandbox model tools, restrict egress, validate tool parameters, classify data and limit outputs. No model prompts can override policy.
- Use centralized, protected audit logs with correlation IDs, retention, alerting and privacy controls. Do not log credentials.
- Review dependency advisories, lock transitive dependencies, scan images, threat model, conduct concurrency/HA/load testing and independent security review.

The 30- and 45-second lifetimes and strict one-use JWTs are teaching choices, not required industry standards. This is not an implementation of DPoP, SPIFFE, OAuth or MCP. The Redis single-node demo does not guarantee replay prevention through state loss or failover.
