# Architecture

## Overview

cred-proxy is a single Go binary that runs two HTTP servers: a proxy and an admin API. Both share a PostgreSQL database and a Vault connection.

```
Agent --> [Proxy :8081] --> External API
               |
          PostgreSQL <--> Vault Transit
               |
Operator --> [Admin API :8080]
```

## Components

### Proxy server

Handles all requests to `/s/<secret-id>/<path>`. Flow on each request:

1. Parse the secret ID from the URL path
2. Authenticate the agent API key (bcrypt comparison against stored hash)
3. Load the secret from PostgreSQL; check it is not revoked
4. Check the agent has a non-revoked grant for this secret
5. Resolve target URL: use `X-Proxy-Target` if present and in `allowed_targets`, otherwise use `default_target`
6. Validate the target against `allowed_targets` (SSRF check)
7. Decrypt the credential (see Encryption below)
8. Build the outgoing request: copy method, path suffix, query params, body
9. Strip hop-by-hop headers
10. Inject the credential
11. Execute the request and pipe the response body back
12. Write an audit log entry (async)

The proxy does not buffer the response body. It uses `io.Copy` to pipe it directly, so SSE and chunked responses work without modification.

### Admin API

CRUD for secrets, agent keys, and grants. All endpoints require the `ADMIN_KEY` header. Not involved in the proxy hot path.

Credentials are write-only: the API never returns plaintext credential values, only metadata.

### Audit log

Each proxy request writes an `AuditEntry` to a buffered channel. A background goroutine drains the channel and batch-inserts into `audit_log`. This keeps audit writes off the critical path. On shutdown, the buffer flushes before exit.

## Encryption

cred-proxy uses envelope encryption with two key layers:

```
plaintext credential
        |
  AES-256-GCM(DEK) --> encrypted_value --> stored in PostgreSQL
        ^
random DEK (32 bytes, crypto/rand)
        |
  Vault Transit Encrypt(DEK) --> encrypted_dek --> stored in PostgreSQL
```

The DEK is generated fresh per secret. It is never written to disk. After encrypting the credential, it is discarded.

On decryption:

1. Call `vault.Decrypt(encrypted_dek)` to get the DEK (memory only)
2. Call `AES-256-GCM.Decrypt(encrypted_value, DEK)` to get the credential (memory only)
3. Use the credential; let both values be collected

If Vault is unreachable, decryption fails and the request is rejected. There is no fallback path that exposes credentials.

### Vault policy

The proxy token has permissions on exactly one key:

```hcl
path "transit/encrypt/cred-proxy-key" {
  capabilities = ["update"]
}

path "transit/decrypt/cred-proxy-key" {
  capabilities = ["update"]
}
```

It cannot list keys, export them, or access anything else in Vault. If the proxy is compromised, an attacker with the proxy's token can only ask Vault to decrypt values, and those calls appear in Vault's audit log.

## SSRF protection

Every outgoing target is validated against `allowed_targets` before the request is made. The check matches on scheme and host:

- `allowed_targets: ["https://api.github.com"]`
- `X-Proxy-Target: https://api.github.com/repos` -- allowed
- `X-Proxy-Target: https://evil.com` -- 403
- `X-Proxy-Target: https://api.github.com.evil.com` -- 403

The proxy also rejects non-HTTP(S) schemes and by default refuses connections to RFC 1918 addresses, which prevents agents from using it to probe internal services.

## Header handling

Hop-by-hop headers are stripped before forwarding:

```
Connection, Keep-Alive, Transfer-Encoding, TE, Trailers,
Upgrade, Proxy-Authorization, Proxy-Authenticate
```

The `Host` header is set to the target host. The agent's `Authorization` header (used to pass the agent API key) is removed before the outgoing request. All other request headers pass through.

Response headers from upstream pass through unchanged, minus hop-by-hop headers.

## Agent authentication

Agent keys are 32 random bytes encoded as hex. The plaintext is returned once at creation and never stored. The database stores a bcrypt hash (cost 12).

Cost 12 takes roughly 250-400ms per comparison. This is deliberate: brute-forcing a leaked hash database is expensive. For high-throughput agents, the proxy maintains a small in-memory LRU cache of recent bcrypt results with a 60-second TTL, so repeated requests from the same agent do not pay the bcrypt cost on every call.

## OAuth 2.0 token management

For `cred_type: oauth2` secrets, the proxy keeps an in-memory cache keyed by secret ID. On each request:

1. Check the cache. If a valid token exists with more than 30 seconds until expiry, use it.
2. If missing or near-expiry, acquire a per-secret mutex, check again, then fetch from the token endpoint.
3. Cache the new token with its expiry.

Token fetch uses the client credentials flow:

```
POST <token_url>
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=...&client_secret=...&scope=...
```

The cache is in-memory. On restart, tokens are refetched on first use.

## Data model

```sql
-- Credentials stored encrypted
secrets (
  id              UUID PRIMARY KEY,
  name            TEXT NOT NULL,
  owner_id        TEXT NOT NULL,
  cred_type       TEXT NOT NULL,
  encrypted_val   BYTEA NOT NULL,
  encrypted_dek   BYTEA NOT NULL,
  inject_config   JSONB NOT NULL DEFAULT '{}',
  allowed_targets TEXT[] NOT NULL,
  default_target  TEXT NOT NULL,
  revoked         BOOLEAN NOT NULL DEFAULT FALSE,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
)

-- Agent keys stored as bcrypt hashes
agent_keys (
  id          UUID PRIMARY KEY,
  key_hash    TEXT NOT NULL,
  agent_id    TEXT NOT NULL,
  owner_id    TEXT NOT NULL,
  revoked     BOOLEAN NOT NULL DEFAULT FALSE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
)

-- Access control matrix
agent_grants (
  agent_id    TEXT NOT NULL,
  secret_id   UUID NOT NULL REFERENCES secrets(id),
  revoked     BOOLEAN NOT NULL DEFAULT FALSE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (agent_id, secret_id)
)

-- Append-only audit log
audit_log (
  id          UUID PRIMARY KEY,
  agent_id    TEXT NOT NULL,
  secret_id   UUID NOT NULL,
  target_url  TEXT NOT NULL,
  method      TEXT NOT NULL,
  status      INT NOT NULL,
  latency_ms  BIGINT NOT NULL,
  ip          TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
)
```

## Threat model

### What this protects against

- Agents learning the credentials they use (credentials never appear in responses or errors)
- A leaked database exposing credentials (only ciphertext is stored)
- A compromised proxy binary or disk exposing credentials (DEKs live in Vault, not on disk)
- Agents reaching unintended targets (SSRF via allowed_targets validation)
- Agents accessing secrets without an explicit grant
- Credential leakage after revocation (revoked flag checked per request)

### What this does not protect against

- A compromised proxy process at runtime (memory can be read from /proc or via debugger)
- A compromised Vault instance (DEK decryption is then possible)
- A compromised admin key (full control over secrets and grants)
- Network interception between proxy and target APIs (mitigated by TLS, which Go's http.Client enforces by default)

### Reducing runtime compromise risk

Run the proxy and Vault on separate hosts. The proxy's Vault token has minimal scope, so an attacker who obtains it can only make decryption calls, which appear in Vault's audit log. Anomalous decryption volume is detectable.

For container deployments: no host network, no privileged flag, no Docker socket bind-mount. This raises the bar for lateral movement without eliminating it.

## Production checklist

- Run Vault in HA mode, not dev mode
- Use Vault AppRole auth instead of a static token
- Enable Vault audit logging to a separate host
- Put the proxy behind a TLS-terminating reverse proxy (Caddy, nginx)
- Do not expose the admin API to the internet
- Use PostgreSQL with connection pooling if request volume is high

## Why Go

The hot path is I/O bound: read request, hit Vault, hit PostgreSQL, forward to target, stream response. Go handles this well. The standard library's `net/http` and `io.Copy` stream responses correctly without buffering, which matters for SSE and large downloads. The binary is roughly 15MB with no external runtime, and the resulting container image can be built from scratch.
