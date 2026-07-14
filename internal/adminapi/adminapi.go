// Package adminapi implements the REST management API for secrets, agent keys,
// grants, and the audit log.
package adminapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/GoGoDrClaw/cred-proxy/internal/crypto"
	"github.com/GoGoDrClaw/cred-proxy/internal/model"
	"github.com/GoGoDrClaw/cred-proxy/internal/store"
	"github.com/hashicorp/vault-client-go"
	"golang.org/x/crypto/bcrypt"
)

const bcryptCost = 12

// Handler is the admin API HTTP handler.
type Handler struct {
	store      store.Store
	vault      *vault.Client
	transitKey string
	adminKey   string
}

// NewHandler creates a new admin API handler and registers all routes on a new chi.Router.
func NewHandler(s store.Store, vc *vault.Client, transitKey, adminKey string) http.Handler {
	h := &Handler{
		store:      s,
		vault:      vc,
		transitKey: transitKey,
		adminKey:   adminKey,
	}

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(h.requireAdminKey)

	r.Post("/admin/secrets", h.createSecret)
	r.Get("/admin/secrets", h.listSecrets)
	r.Get("/admin/secrets/{id}", h.getSecret)
	r.Delete("/admin/secrets/{id}", h.revokeSecret)

	r.Post("/admin/agent-keys", h.createAgentKey)
	r.Delete("/admin/agent-keys/{id}", h.revokeAgentKey)

	r.Post("/admin/grants", h.createGrant)
	r.Delete("/admin/grants/{agentID}/{secretID}", h.revokeGrant)

	r.Get("/admin/audit", h.listAudit)

	return r
}

// requireAdminKey is middleware that validates the ADMIN_KEY bearer token.
func (h *Handler) requireAdminKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		key := strings.TrimPrefix(auth, "Bearer ")
		if key == "" || key != h.adminKey {
			writeError(w, http.StatusUnauthorized, "invalid admin key")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// createSecretRequest is the request body for POST /admin/secrets.
type createSecretRequest struct {
	Name           string                 `json:"name"`
	OwnerID        string                 `json:"owner_id"`
	CredType       string                 `json:"cred_type"`
	Credential     map[string]interface{} `json:"credential"`
	InjectConfig   model.InjectConfig     `json:"inject_config"`
	AllowedTargets []string               `json:"allowed_targets"`
	DefaultTarget  string                 `json:"default_target"`
}

func (h *Handler) createSecret(w http.ResponseWriter, r *http.Request) {
	var req createSecretRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if req.Name == "" || req.CredType == "" || len(req.AllowedTargets) == 0 || req.DefaultTarget == "" {
		writeError(w, http.StatusBadRequest, "name, cred_type, allowed_targets, and default_target are required")
		return
	}

	// Serialize and encrypt the credential.
	credJSON, err := json.Marshal(req.Credential)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid credential")
		return
	}

	encVal, encDEK, err := crypto.Encrypt(r.Context(), h.vault, h.transitKey, credJSON)
	if err != nil {
		slog.Error("encrypt credential", "err", err)
		writeError(w, http.StatusInternalServerError, "encryption failed")
		return
	}

	s := &model.Secret{
		Name:           req.Name,
		OwnerID:        req.OwnerID,
		CredType:       req.CredType,
		EncryptedValue: encVal,
		EncryptedDEK:   encDEK,
		InjectConfig:   req.InjectConfig,
		AllowedTargets: req.AllowedTargets,
		DefaultTarget:  req.DefaultTarget,
	}
	if err := h.store.CreateSecret(r.Context(), s); err != nil {
		slog.Error("create secret", "err", err)
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]string{"id": s.ID, "name": s.Name})
}

func (h *Handler) listSecrets(w http.ResponseWriter, r *http.Request) {
	ownerID := r.URL.Query().Get("owner_id")
	secrets, err := h.store.ListSecrets(r.Context(), ownerID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	writeJSON(w, http.StatusOK, sanitizeSecrets(secrets))
}

func (h *Handler) getSecret(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	s, err := h.store.GetSecret(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, sanitizeSecret(s))
}

func (h *Handler) revokeSecret(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := h.store.RevokeSecret(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// createAgentKeyRequest is the request body for POST /admin/agent-keys.
type createAgentKeyRequest struct {
	AgentID string `json:"agent_id"`
	OwnerID string `json:"owner_id"`
}

func (h *Handler) createAgentKey(w http.ResponseWriter, r *http.Request) {
	var req createAgentKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if req.AgentID == "" {
		writeError(w, http.StatusBadRequest, "agent_id is required")
		return
	}

	// Generate a random 32-byte key, hex-encoded.
	rawKey := make([]byte, 32)
	if _, err := rand.Read(rawKey); err != nil {
		writeError(w, http.StatusInternalServerError, "key generation failed")
		return
	}
	plaintextKey := hex.EncodeToString(rawKey)

	hash, err := bcrypt.GenerateFromPassword([]byte(plaintextKey), bcryptCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "key hashing failed")
		return
	}

	ak := &model.AgentKey{
		KeyHash: string(hash),
		AgentID: req.AgentID,
		OwnerID: req.OwnerID,
	}
	if err := h.store.CreateAgentKey(r.Context(), ak); err != nil {
		slog.Error("create agent key", "err", err)
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	// Return the plaintext key once. It is never stored and cannot be recovered.
	writeJSON(w, http.StatusCreated, map[string]string{
		"id":      ak.ID,
		"key":     plaintextKey,
		"warning": "store this key — it will not be shown again",
	})
}

func (h *Handler) revokeAgentKey(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := h.store.RevokeAgentKey(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// createGrantRequest is the request body for POST /admin/grants.
type createGrantRequest struct {
	AgentID  string `json:"agent_id"`
	SecretID string `json:"secret_id"`
}

func (h *Handler) createGrant(w http.ResponseWriter, r *http.Request) {
	var req createGrantRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	g := &model.AgentGrant{AgentID: req.AgentID, SecretID: req.SecretID}
	if err := h.store.CreateGrant(r.Context(), g); err != nil {
		slog.Error("create grant", "err", err)
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) revokeGrant(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentID")
	secretID := chi.URLParam(r, "secretID")
	if err := h.store.RevokeGrant(r.Context(), agentID, secretID); err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var since time.Time
	if s := q.Get("since"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid since parameter, use RFC3339")
			return
		}
		since = t
	}

	entries, err := h.store.ListAudit(r.Context(), store.AuditFilter{
		AgentID:  q.Get("agent_id"),
		SecretID: q.Get("secret_id"),
		Since:    since,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

// sanitizeSecret returns a Secret without the encrypted credential fields.
func sanitizeSecret(s *model.Secret) map[string]interface{} {
	return map[string]interface{}{
		"id":              s.ID,
		"name":            s.Name,
		"owner_id":        s.OwnerID,
		"cred_type":       s.CredType,
		"inject_config":   s.InjectConfig,
		"allowed_targets": s.AllowedTargets,
		"default_target":  s.DefaultTarget,
		"revoked":         s.Revoked,
		"created_at":      s.CreatedAt,
	}
}

func sanitizeSecrets(secrets []*model.Secret) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(secrets))
	for _, s := range secrets {
		out = append(out, sanitizeSecret(s))
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Error("write JSON response", "err", err)
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// Ensure Handler satisfies the context.Context consumer interface implicitly
// via store calls.
var _ context.Context = (*http.Request)(nil).Context()
