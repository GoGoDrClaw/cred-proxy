# cred-proxy

An HTTP reverse proxy that injects credentials into outgoing API requests. Agents call the proxy instead of the real API; the proxy adds authentication (tokens, headers, query params) and forwards the request. Agents never see the actual credentials.

## How it works

Each secret has a credential (API key, Bearer token, OAuth2 client, etc.) and a list of allowed target URLs. Agents authenticate with their own API key and make requests to:

```
/s/<secret-id>/<path>
```

The proxy validates the agent key, checks access permissions, resolves the target URL, decrypts the credential in memory, injects it into the outgoing request, streams the response back, and writes an audit log entry. Request body, method, headers, and query parameters pass through unchanged.

## Supported credential types

- Bearer token
- API key (any header name)
- Basic auth (username + password)
- Query parameter
- Cookie
- OAuth 2.0 client credentials (token fetched and cached, refreshed before expiry)
- Custom headers (arbitrary key-value pairs)

## Security model

Credentials are stored encrypted in PostgreSQL using AES-256-GCM with per-secret data encryption keys (DEKs). Each DEK is encrypted by HashiCorp Vault's Transit engine. The proxy holds a Vault token that can only decrypt, never export keys.

On each request, the proxy decrypts the DEK via Vault, decrypts the credential in memory, uses it, then discards both. Nothing is written to disk. Revocation takes effect on the next request without a restart. The proxy only forwards to URLs listed in the secret's `allowed_targets`; anything else returns 403.

Full details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Requirements

- Docker and Docker Compose v2

Vault and PostgreSQL are included in the provided compose file.

## Quick start

```bash
git clone https://github.com/GoGoDrClaw/cred-proxy
cd cred-proxy
cp .env.example .env
docker compose up -d
```

Admin API: `http://localhost:8080`
Proxy: `http://localhost:8081`

### Create a secret

```bash
curl -X POST http://localhost:8080/admin/secrets \
  -H "Authorization: Bearer $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "github-token",
    "cred_type": "bearer",
    "credential": {"token": "ghp_your_token_here"},
    "allowed_targets": ["https://api.github.com"],
    "default_target": "https://api.github.com"
  }'
```

### Create an agent key

```bash
curl -X POST http://localhost:8080/admin/agent-keys \
  -H "Authorization: Bearer $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"agent_id": "my-bot"}'
```

Returns a plaintext key once. Store it; it is not retrievable again.

### Grant access

```bash
curl -X POST http://localhost:8080/admin/grants \
  -H "Authorization: Bearer $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"agent_id": "my-bot", "secret_id": "<secret-id>"}'
```

### Make a request through the proxy

```bash
curl http://localhost:8081/s/<secret-id>/repos/myorg/myrepo \
  -H "Authorization: Bearer $AGENT_KEY"
```

Hits `https://api.github.com/repos/myorg/myrepo` with the stored token injected.

## Configuration

All configuration comes from environment variables. See `.env.example` for the full list.

| Variable | Description |
|---|---|
| DATABASE_URL | PostgreSQL connection string |
| VAULT_ADDR | Vault server address |
| VAULT_TOKEN | Vault token (AppRole recommended for production) |
| VAULT_TRANSIT_KEY | Vault Transit key name |
| ADMIN_KEY | API key for admin endpoints |
| PROXY_PORT | Proxy port (default: 8081) |
| ADMIN_PORT | Admin API port (default: 8080) |
| REQUEST_TIMEOUT | Outgoing request timeout (default: 30s) |

## License

MIT
