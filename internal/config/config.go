// Package config loads runtime configuration from environment variables.
package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

// Config holds all runtime configuration for cred-proxy.
type Config struct {
	// DatabaseURL is the PostgreSQL connection string.
	DatabaseURL string
	// VaultAddr is the Vault server address, e.g. http://vault:8200.
	VaultAddr string
	// VaultToken is the Vault authentication token.
	VaultToken string
	// VaultTransitKey is the name of the Vault Transit key used for DEK encryption.
	VaultTransitKey string
	// AdminKey is the bearer token required to access admin endpoints.
	AdminKey string
	// ProxyPort is the port the proxy server listens on.
	ProxyPort int
	// AdminPort is the port the admin API listens on.
	AdminPort int
	// RequestTimeout is the maximum duration for outgoing proxy requests.
	RequestTimeout time.Duration
	// AllowPrivateTargets, when true, permits forwarding to RFC 1918 addresses.
	// Disabled by default to prevent SSRF against internal infrastructure.
	AllowPrivateTargets bool
}

// Load reads configuration from environment variables. Returns an error if any
// required variable is missing or invalid.
func Load() (*Config, error) {
	c := &Config{}

	var err error

	c.DatabaseURL, err = require("DATABASE_URL")
	if err != nil {
		return nil, err
	}

	c.VaultAddr, err = require("VAULT_ADDR")
	if err != nil {
		return nil, err
	}

	c.VaultToken, err = require("VAULT_TOKEN")
	if err != nil {
		return nil, err
	}

	c.VaultTransitKey = getOr("VAULT_TRANSIT_KEY", "cred-proxy-key")

	c.AdminKey, err = require("ADMIN_KEY")
	if err != nil {
		return nil, err
	}

	c.ProxyPort, err = getIntOr("PROXY_PORT", 8081)
	if err != nil {
		return nil, fmt.Errorf("PROXY_PORT: %w", err)
	}

	c.AdminPort, err = getIntOr("ADMIN_PORT", 8080)
	if err != nil {
		return nil, fmt.Errorf("ADMIN_PORT: %w", err)
	}

	c.RequestTimeout, err = getDurationOr("REQUEST_TIMEOUT", 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("REQUEST_TIMEOUT: %w", err)
	}

	c.AllowPrivateTargets = os.Getenv("ALLOW_PRIVATE_TARGETS") == "true"

	return c, nil
}

func require(key string) (string, error) {
	v := os.Getenv(key)
	if v == "" {
		return "", fmt.Errorf("required environment variable %s is not set", key)
	}
	return v, nil
}

func getOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getIntOr(key string, fallback int) (int, error) {
	v := os.Getenv(key)
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("invalid integer %q: %w", v, err)
	}
	return n, nil
}

func getDurationOr(key string, fallback time.Duration) (time.Duration, error) {
	v := os.Getenv(key)
	if v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", v, err)
	}
	return d, nil
}
