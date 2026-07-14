// Package proxy implements the credential-injecting reverse proxy handler.
package proxy

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/GoGoDrClaw/cred-proxy/internal/audit"
	"github.com/GoGoDrClaw/cred-proxy/internal/injector"
	"github.com/GoGoDrClaw/cred-proxy/internal/model"
	"github.com/GoGoDrClaw/cred-proxy/internal/store"
	"golang.org/x/crypto/bcrypt"
)

// hopByHopHeaders lists headers that must not be forwarded between hops.
// See RFC 7230 §6.1.
var hopByHopHeaders = []string{
	"Connection", "Keep-Alive", "Transfer-Encoding", "TE",
	"Trailers", "Upgrade", "Proxy-Authorization", "Proxy-Authenticate",
}

// bcryptCacheEntry is a cached bcrypt result.
type bcryptCacheEntry struct {
	ok        bool
	expiresAt time.Time
}

// Handler is the HTTP handler for the proxy server.
type Handler struct {
	store          store.Store
	injector       *injector.Injector
	auditWriter    *audit.Writer
	client         *http.Client
	allowPrivate   bool
	bcryptCache    map[string]*bcryptCacheEntry
	bcryptCacheTTL time.Duration
}

// NewHandler creates a proxy Handler.
func NewHandler(
	s store.Store,
	inj *injector.Injector,
	aw *audit.Writer,
	timeout time.Duration,
	allowPrivate bool,
) *Handler {
	return &Handler{
		store:          s,
		injector:       inj,
		auditWriter:    aw,
		allowPrivate:   allowPrivate,
		bcryptCache:    make(map[string]*bcryptCacheEntry),
		bcryptCacheTTL: 60 * time.Second,
		client: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				// Do not follow redirects automatically; pass them back to the agent.
				return http.ErrUseLastResponse
			},
		},
	}
}

// ServeHTTP handles GET/POST/PUT/DELETE/PATCH/etc. requests to /s/{secretID}/*path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	secretID := chi.URLParam(r, "secretID")
	pathSuffix := chi.URLParam(r, "*")

	// Authenticate the agent.
	agentID, err := h.authenticate(r.Context(), r)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	// Load the secret.
	secret, err := h.store.GetSecret(r.Context(), secretID)
	if err != nil {
		http.Error(w, "secret not found", http.StatusNotFound)
		return
	}
	if secret.Revoked {
		http.Error(w, "secret revoked", http.StatusForbidden)
		return
	}

	// Check grant.
	ok, err := h.store.HasGrant(r.Context(), agentID, secretID)
	if err != nil || !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// Resolve and validate target URL.
	targetBase, err := h.resolveTarget(r, secret)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	// Build outgoing URL.
	outURL, err := buildURL(targetBase, pathSuffix, r.URL.RawQuery)
	if err != nil {
		http.Error(w, "invalid target URL", http.StatusBadGateway)
		return
	}

	// Build outgoing request.
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL, r.Body)
	if err != nil {
		http.Error(w, "failed to build request", http.StatusInternalServerError)
		return
	}

	// Copy and sanitize headers.
	copyHeaders(outReq.Header, r.Header)
	stripHopByHop(outReq.Header)
	outReq.Header.Del("Authorization") // remove agent auth before injecting credential

	// Inject credential.
	if err := h.injector.Inject(r.Context(), secret, outReq); err != nil {
		slog.Error("credential injection failed", "err", err, "secret_id", secretID)
		http.Error(w, "credential error", http.StatusInternalServerError)
		return
	}

	// Forward request.
	resp, err := h.client.Do(outReq)
	if err != nil {
		http.Error(w, "upstream error", http.StatusBadGateway)
		h.writeAudit(agentID, secret, outURL, r.Method, http.StatusBadGateway, start, r)
		return
	}
	defer resp.Body.Close()

	// Copy response headers and status.
	copyHeaders(w.Header(), resp.Header)
	stripHopByHop(w.Header())
	w.WriteHeader(resp.StatusCode)

	// Stream response body without buffering.
	if _, err := io.Copy(w, resp.Body); err != nil {
		slog.Warn("response copy interrupted", "err", err, "secret_id", secretID)
	}

	h.writeAudit(agentID, secret, outURL, r.Method, resp.StatusCode, start, r)
}

// authenticate extracts and validates the agent API key from the Authorization
// header. Returns the agent ID on success.
func (h *Handler) authenticate(ctx context.Context, r *http.Request) (string, error) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return "", fmt.Errorf("missing bearer token")
	}
	key := strings.TrimPrefix(auth, "Bearer ")
	if key == "" {
		return "", fmt.Errorf("empty bearer token")
	}

	// We don't know which agent_id to look up without scanning — so we do a
	// full table scan via a dedicated lookup. In practice, key lengths are
	// long enough that the bcrypt cost + LRU cache makes this safe.
	// A better production approach: encode the key ID in the token itself
	// (e.g. "kid.secret"), then look up by ID.
	//
	// For now: scan all non-revoked keys, bcrypt-compare, cache hits.
	agentKeys, err := h.store.ListAgentKeys(ctx, "") // "" = all agents
	if err != nil {
		return "", fmt.Errorf("list agent keys: %w", err)
	}

	for _, ak := range agentKeys {
		cacheKey := ak.ID + ":" + key

		// Check bcrypt cache first.
		if entry, ok := h.bcryptCache[cacheKey]; ok && time.Now().Before(entry.expiresAt) {
			if entry.ok {
				return ak.AgentID, nil
			}
			continue
		}

		// bcrypt comparison.
		err := bcrypt.CompareHashAndPassword([]byte(ak.KeyHash), []byte(key))
		hit := err == nil
		h.bcryptCache[cacheKey] = &bcryptCacheEntry{
			ok:        hit,
			expiresAt: time.Now().Add(h.bcryptCacheTTL),
		}
		if hit {
			return ak.AgentID, nil
		}
	}

	return "", fmt.Errorf("invalid agent key")
}

// resolveTarget returns the target base URL for the request, validating it
// against the secret's allowed_targets list.
func (h *Handler) resolveTarget(r *http.Request, s *model.Secret) (string, error) {
	target := r.Header.Get("X-Proxy-Target")
	if target == "" {
		target = s.DefaultTarget
	}

	if !isAllowed(target, s.AllowedTargets) {
		return "", fmt.Errorf("target %q is not in the allowed list for this secret", target)
	}

	if !h.allowPrivate {
		if err := rejectPrivate(target); err != nil {
			return "", err
		}
	}

	return target, nil
}

// isAllowed returns true if target starts with one of the allowed base URLs
// (scheme + host match).
func isAllowed(target string, allowed []string) bool {
	t, err := url.Parse(target)
	if err != nil {
		return false
	}
	if t.Scheme != "http" && t.Scheme != "https" {
		return false
	}
	for _, a := range allowed {
		au, err := url.Parse(a)
		if err != nil {
			continue
		}
		if t.Scheme == au.Scheme && t.Host == au.Host {
			return true
		}
	}
	return false
}

// rejectPrivate returns an error if the target resolves to an RFC 1918 or
// loopback address.
func rejectPrivate(target string) error {
	u, err := url.Parse(target)
	if err != nil {
		return err
	}
	host := u.Hostname()
	ips, err := net.LookupHost(host)
	if err != nil {
		// If we can't resolve, block conservatively.
		return fmt.Errorf("cannot resolve host %q", host)
	}
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			return fmt.Errorf("target %q resolves to a private address", host)
		}
	}
	return nil
}

// buildURL combines the target base URL with the path suffix and query string.
func buildURL(base, pathSuffix, rawQuery string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	if pathSuffix != "" {
		if !strings.HasPrefix(pathSuffix, "/") {
			pathSuffix = "/" + pathSuffix
		}
		u.Path = strings.TrimRight(u.Path, "/") + pathSuffix
	}
	u.RawQuery = rawQuery
	return u.String(), nil
}

// copyHeaders copies all headers from src to dst.
func copyHeaders(dst, src http.Header) {
	for k, vs := range src {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

// stripHopByHop removes hop-by-hop headers from h.
func stripHopByHop(h http.Header) {
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
	// Also strip headers listed in the Connection header.
	if conn := h.Get("Connection"); conn != "" {
		for _, f := range strings.Split(conn, ",") {
			h.Del(strings.TrimSpace(f))
		}
	}
}

// writeAudit enqueues an audit entry without blocking.
func (h *Handler) writeAudit(agentID string, s *model.Secret, targetURL, method string, status int, start time.Time, r *http.Request) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	h.auditWriter.Write(&model.AuditEntry{
		AgentID:   agentID,
		SecretID:  s.ID,
		TargetURL: targetURL,
		Method:    method,
		Status:    status,
		LatencyMs: time.Since(start).Milliseconds(),
		IP:        ip,
	})
}
