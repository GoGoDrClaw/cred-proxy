// Package store defines the persistence interface and PostgreSQL implementation.
package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/GoGoDrClaw/cred-proxy/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store is the persistence interface. All methods accept a context for
// cancellation and deadline propagation.
type Store interface {
	// CreateSecret persists a new secret. ID and CreatedAt are set by the store.
	CreateSecret(ctx context.Context, s *model.Secret) error
	// GetSecret retrieves a secret by ID. Returns pgx.ErrNoRows if not found.
	GetSecret(ctx context.Context, id string) (*model.Secret, error)
	// ListSecrets returns all non-revoked secrets for an owner.
	ListSecrets(ctx context.Context, ownerID string) ([]*model.Secret, error)
	// RevokeSecret marks a secret as revoked.
	RevokeSecret(ctx context.Context, id string) error

	// CreateAgentKey persists a new agent key. ID and CreatedAt are set by the store.
	CreateAgentKey(ctx context.Context, k *model.AgentKey) error
	// GetAgentKeyByHash returns the agent key record matching the given hash prefix.
	// Used during authentication to look up the key for bcrypt comparison.
	ListAgentKeys(ctx context.Context, agentID string) ([]*model.AgentKey, error)
	// RevokeAgentKey marks an agent key as revoked.
	RevokeAgentKey(ctx context.Context, id string) error

	// CreateGrant grants an agent access to a secret.
	CreateGrant(ctx context.Context, g *model.AgentGrant) error
	// RevokeGrant removes access for an agent to a secret.
	RevokeGrant(ctx context.Context, agentID, secretID string) error
	// HasGrant returns true if the agent has a non-revoked grant for the secret.
	HasGrant(ctx context.Context, agentID, secretID string) (bool, error)

	// WriteAudit appends an audit log entry.
	WriteAudit(ctx context.Context, e *model.AuditEntry) error
	// ListAudit returns audit entries, most recent first, with optional filters.
	ListAudit(ctx context.Context, filter AuditFilter) ([]*model.AuditEntry, error)

	// Close releases all connections.
	Close()
}

// AuditFilter controls which audit log entries are returned.
type AuditFilter struct {
	AgentID  string
	SecretID string
	Since    time.Time
	Limit    int
}

// Postgres is the PostgreSQL-backed implementation of Store.
type Postgres struct {
	pool *pgxpool.Pool
}

// NewPostgres opens a connection pool to the given PostgreSQL URL.
func NewPostgres(ctx context.Context, url string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("open pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("ping: %w", err)
	}
	return &Postgres{pool: pool}, nil
}

// Close releases all connections.
func (p *Postgres) Close() {
	p.pool.Close()
}

// CreateSecret inserts a new secret record.
func (p *Postgres) CreateSecret(ctx context.Context, s *model.Secret) error {
	s.ID = uuid.New().String()
	s.CreatedAt = time.Now().UTC()

	cfg, err := json.Marshal(s.InjectConfig)
	if err != nil {
		return fmt.Errorf("marshal inject_config: %w", err)
	}

	_, err = p.pool.Exec(ctx, `
		INSERT INTO secrets
			(id, name, owner_id, cred_type, encrypted_val, encrypted_dek,
			 inject_config, allowed_targets, default_target, revoked, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		s.ID, s.Name, s.OwnerID, s.CredType,
		s.EncryptedValue, s.EncryptedDEK,
		cfg, s.AllowedTargets, s.DefaultTarget,
		s.Revoked, s.CreatedAt,
	)
	return err
}

// GetSecret retrieves a secret by ID.
func (p *Postgres) GetSecret(ctx context.Context, id string) (*model.Secret, error) {
	row := p.pool.QueryRow(ctx, `
		SELECT id, name, owner_id, cred_type, encrypted_val, encrypted_dek,
		       inject_config, allowed_targets, default_target, revoked, created_at
		FROM secrets WHERE id = $1`, id)
	return scanSecret(row)
}

// ListSecrets returns all secrets for an owner, excluding revoked ones.
func (p *Postgres) ListSecrets(ctx context.Context, ownerID string) ([]*model.Secret, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, name, owner_id, cred_type, encrypted_val, encrypted_dek,
		       inject_config, allowed_targets, default_target, revoked, created_at
		FROM secrets WHERE owner_id = $1 AND revoked = FALSE
		ORDER BY created_at DESC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*model.Secret
	for rows.Next() {
		s, err := scanSecret(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// RevokeSecret marks a secret as revoked.
func (p *Postgres) RevokeSecret(ctx context.Context, id string) error {
	_, err := p.pool.Exec(ctx, `UPDATE secrets SET revoked = TRUE WHERE id = $1`, id)
	return err
}

// CreateAgentKey inserts a new agent key record.
func (p *Postgres) CreateAgentKey(ctx context.Context, k *model.AgentKey) error {
	k.ID = uuid.New().String()
	k.CreatedAt = time.Now().UTC()
	_, err := p.pool.Exec(ctx, `
		INSERT INTO agent_keys (id, key_hash, agent_id, owner_id, revoked, created_at)
		VALUES ($1,$2,$3,$4,$5,$6)`,
		k.ID, k.KeyHash, k.AgentID, k.OwnerID, k.Revoked, k.CreatedAt,
	)
	return err
}

// ListAgentKeys returns all non-revoked keys for a given agent ID.
func (p *Postgres) ListAgentKeys(ctx context.Context, agentID string) ([]*model.AgentKey, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, key_hash, agent_id, owner_id, revoked, created_at
		FROM agent_keys WHERE agent_id = $1 AND revoked = FALSE`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*model.AgentKey
	for rows.Next() {
		k := &model.AgentKey{}
		if err := rows.Scan(&k.ID, &k.KeyHash, &k.AgentID, &k.OwnerID, &k.Revoked, &k.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// RevokeAgentKey marks an agent key as revoked.
func (p *Postgres) RevokeAgentKey(ctx context.Context, id string) error {
	_, err := p.pool.Exec(ctx, `UPDATE agent_keys SET revoked = TRUE WHERE id = $1`, id)
	return err
}

// CreateGrant inserts an agent-secret grant.
func (p *Postgres) CreateGrant(ctx context.Context, g *model.AgentGrant) error {
	g.CreatedAt = time.Now().UTC()
	_, err := p.pool.Exec(ctx, `
		INSERT INTO agent_grants (agent_id, secret_id, revoked, created_at)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (agent_id, secret_id) DO UPDATE SET revoked = FALSE`,
		g.AgentID, g.SecretID, false, g.CreatedAt,
	)
	return err
}

// RevokeGrant marks a grant as revoked.
func (p *Postgres) RevokeGrant(ctx context.Context, agentID, secretID string) error {
	_, err := p.pool.Exec(ctx, `
		UPDATE agent_grants SET revoked = TRUE
		WHERE agent_id = $1 AND secret_id = $2`, agentID, secretID)
	return err
}

// HasGrant returns true if the agent has an active grant for the secret.
func (p *Postgres) HasGrant(ctx context.Context, agentID, secretID string) (bool, error) {
	var ok bool
	err := p.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM agent_grants
			WHERE agent_id = $1 AND secret_id = $2 AND revoked = FALSE
		)`, agentID, secretID).Scan(&ok)
	return ok, err
}

// WriteAudit inserts a single audit log entry.
func (p *Postgres) WriteAudit(ctx context.Context, e *model.AuditEntry) error {
	e.ID = uuid.New().String()
	e.CreatedAt = time.Now().UTC()
	_, err := p.pool.Exec(ctx, `
		INSERT INTO audit_log
			(id, agent_id, secret_id, target_url, method, status, latency_ms, ip, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		e.ID, e.AgentID, e.SecretID, e.TargetURL,
		e.Method, e.Status, e.LatencyMs, e.IP, e.CreatedAt,
	)
	return err
}

// ListAudit returns audit entries matching the given filter.
func (p *Postgres) ListAudit(ctx context.Context, f AuditFilter) ([]*model.AuditEntry, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}

	rows, err := p.pool.Query(ctx, `
		SELECT id, agent_id, secret_id, target_url, method, status, latency_ms, ip, created_at
		FROM audit_log
		WHERE ($1 = '' OR agent_id = $1)
		  AND ($2 = '' OR secret_id::text = $2)
		  AND ($3 = '0001-01-01 00:00:00+00' OR created_at >= $3)
		ORDER BY created_at DESC
		LIMIT $4`,
		f.AgentID, f.SecretID, f.Since, f.Limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*model.AuditEntry
	for rows.Next() {
		e := &model.AuditEntry{}
		if err := rows.Scan(&e.ID, &e.AgentID, &e.SecretID, &e.TargetURL,
			&e.Method, &e.Status, &e.LatencyMs, &e.IP, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// scanSecret reads a Secret from a pgx row.
func scanSecret(row pgx.Row) (*model.Secret, error) {
	s := &model.Secret{}
	var cfgRaw []byte
	err := row.Scan(
		&s.ID, &s.Name, &s.OwnerID, &s.CredType,
		&s.EncryptedValue, &s.EncryptedDEK,
		&cfgRaw, &s.AllowedTargets, &s.DefaultTarget,
		&s.Revoked, &s.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(cfgRaw, &s.InjectConfig); err != nil {
		return nil, fmt.Errorf("unmarshal inject_config: %w", err)
	}
	return s, nil
}
