// Package oauth manages OAuth2 client credentials tokens with automatic refresh.
package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/GoGoDrClaw/cred-proxy/internal/model"
)

// renewalBuffer is how far before expiry to refresh the token.
const renewalBuffer = 30 * time.Second

// entry is a cached token.
type entry struct {
	token     string
	expiresAt time.Time
}

// Cache fetches and caches OAuth2 client credentials tokens.
// One cache instance is shared across the proxy.
type Cache struct {
	mu      sync.Mutex
	entries map[string]*entry
	client  *http.Client
}

// NewCache returns a Cache with a reasonable HTTP client timeout.
func NewCache() *Cache {
	return &Cache{
		entries: make(map[string]*entry),
		client:  &http.Client{Timeout: 15 * time.Second},
	}
}

// Token returns a valid access token for the given secret. If the cached token
// is missing or within renewalBuffer of expiry, it fetches a new one.
func (c *Cache) Token(ctx context.Context, secretID string, cred *model.OAuth2Credential) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if e, ok := c.entries[secretID]; ok {
		if time.Until(e.expiresAt) > renewalBuffer {
			return e.token, nil
		}
	}

	// Fetch a new token.
	token, expiresIn, err := c.fetch(ctx, cred)
	if err != nil {
		return "", err
	}

	c.entries[secretID] = &entry{
		token:     token,
		expiresAt: time.Now().Add(time.Duration(expiresIn) * time.Second),
	}
	return token, nil
}

// Invalidate removes the cached token for a secret, forcing a re-fetch on the
// next call to Token. Use this after a 401 response from the upstream.
func (c *Cache) Invalidate(secretID string) {
	c.mu.Lock()
	delete(c.entries, secretID)
	c.mu.Unlock()
}

// fetch performs the client credentials token request.
func (c *Cache) fetch(ctx context.Context, cred *model.OAuth2Credential) (token string, expiresIn int, err error) {
	body := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {cred.ClientID},
		"client_secret": {cred.ClientSecret},
	}
	if cred.Scope != "" {
		body.Set("scope", cred.Scope)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cred.TokenURL,
		strings.NewReader(body.Encode()))
	if err != nil {
		return "", 0, fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("token endpoint returned %d", resp.StatusCode)
	}

	var result struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", 0, fmt.Errorf("decode token response: %w", err)
	}
	if result.AccessToken == "" {
		return "", 0, fmt.Errorf("token endpoint returned empty access_token")
	}
	if result.ExpiresIn <= 0 {
		result.ExpiresIn = 3600 // default to 1 hour if not specified
	}

	return result.AccessToken, result.ExpiresIn, nil
}
