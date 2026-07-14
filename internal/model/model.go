// Package model defines the core data types used throughout cred-proxy.
package model

import "time"

// CredType enumerates the supported authentication strategies.
const (
	CredTypeBearer  = "bearer"
	CredTypeBasic   = "basic"
	CredTypeAPIKey  = "apikey"
	CredTypeQuery   = "query"
	CredTypeCookie  = "cookie"
	CredTypeOAuth2  = "oauth2"
	CredTypeCustom  = "custom"
)

// InjectConfig controls how a credential is added to an outgoing request.
type InjectConfig struct {
	// HeaderName is the header to set for apikey and custom credential types.
	HeaderName string `json:"header_name,omitempty"`
	// QueryParam is the query parameter name used for query credential types.
	QueryParam string `json:"query_param,omitempty"`
	// CookieName is the cookie name used for cookie credential types.
	CookieName string `json:"cookie_name,omitempty"`
	// Template overrides the default injection format. Use {token} as placeholder.
	// Example: "Token {token}" produces "Authorization: Token abc123".
	Template string `json:"template,omitempty"`
	// ExtraHeaders holds additional headers for custom credential types.
	ExtraHeaders map[string]string `json:"extra_headers,omitempty"`
}

// BearerCredential holds a static bearer token.
type BearerCredential struct {
	Token string `json:"token"`
}

// BasicCredential holds a username and password for HTTP Basic auth.
type BasicCredential struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// APIKeyCredential holds a static API key.
type APIKeyCredential struct {
	Key string `json:"key"`
}

// QueryCredential holds a value to be added as a query parameter.
type QueryCredential struct {
	Value string `json:"value"`
}

// CookieCredential holds a cookie value.
type CookieCredential struct {
	Value string `json:"value"`
}

// OAuth2Credential holds OAuth2 client credentials flow configuration.
type OAuth2Credential struct {
	TokenURL     string `json:"token_url"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	Scope        string `json:"scope,omitempty"`
}

// CustomCredential holds arbitrary headers to inject.
type CustomCredential struct {
	Headers map[string]string `json:"headers"`
}

// Secret is a stored credential configuration.
type Secret struct {
	// ID is a UUID assigned at creation.
	ID string
	// Name is a human-readable label.
	Name string
	// OwnerID identifies the owner (user or team).
	OwnerID string
	// CredType is one of the CredType* constants.
	CredType string
	// EncryptedValue is the AES-256-GCM ciphertext of the credential JSON.
	EncryptedValue []byte
	// EncryptedDEK is the Vault-encrypted data encryption key.
	EncryptedDEK []byte
	// InjectConfig controls how the credential is injected.
	InjectConfig InjectConfig
	// AllowedTargets is the list of base URLs this secret may forward to.
	// SSRF protection: requests are rejected if the target is not in this list.
	AllowedTargets []string
	// DefaultTarget is used when no X-Proxy-Target header is provided.
	DefaultTarget string
	// Revoked, when true, causes all requests using this secret to be rejected.
	Revoked bool
	// CreatedAt is the creation timestamp.
	CreatedAt time.Time
}

// AgentKey is an API key used by an agent to authenticate with the proxy.
// The plaintext key is never stored; only the bcrypt hash is persisted.
type AgentKey struct {
	// ID is a UUID assigned at creation.
	ID string
	// KeyHash is the bcrypt hash of the plaintext key.
	KeyHash string
	// AgentID is a logical identifier for the agent (not a UUID; set by the caller).
	AgentID string
	// OwnerID identifies the owner.
	OwnerID string
	// Revoked, when true, causes all requests from this agent key to be rejected.
	Revoked bool
	// CreatedAt is the creation timestamp.
	CreatedAt time.Time
}

// AgentGrant records that an agent is permitted to use a specific secret.
type AgentGrant struct {
	// AgentID matches AgentKey.AgentID.
	AgentID string
	// SecretID is the Secret.ID being granted.
	SecretID string
	// Revoked, when true, removes access without deleting the record.
	Revoked bool
	// CreatedAt is the creation timestamp.
	CreatedAt time.Time
}

// AuditEntry records a single proxy request.
type AuditEntry struct {
	// ID is a UUID assigned at write time.
	ID string
	// AgentID is the agent that made the request.
	AgentID string
	// SecretID is the secret that was used.
	SecretID string
	// TargetURL is the full URL the request was forwarded to.
	TargetURL string
	// Method is the HTTP method.
	Method string
	// Status is the HTTP response status code from the upstream.
	Status int
	// LatencyMs is the round-trip time in milliseconds.
	LatencyMs int64
	// IP is the client IP address.
	IP string
	// CreatedAt is when the request completed.
	CreatedAt time.Time
}
