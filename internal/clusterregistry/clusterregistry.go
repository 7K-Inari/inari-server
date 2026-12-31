// Package clusterregistry implements the Cluster Registry module (plan
// §5.2): cluster records (identity, reported k8s version/labels, connection
// health — never a kubeconfig), one-time TTL'd registration tokens, optional
// enrollment approval, and revocation via the Keycloak client.
package clusterregistry

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/planlimits"
	"github.com/7K-Inari/inari-server/internal/types"
)

var (
	ErrClusterNotFound   = errors.New("cluster not found")
	ErrClusterNameTaken  = errors.New("cluster name already exists in tenant")
	ErrTokenInvalid      = errors.New("registration token invalid")
	ErrTokenNotFound     = errors.New("registration token not found")
	ErrTokenExpired      = errors.New("registration token expired")
	ErrTokenUsed         = errors.New("registration token already used")
	ErrClusterNotPending = errors.New("cluster is not pending approval")
	ErrClusterRevoked    = errors.New("cluster is revoked")
	// ErrClusterNotPendingDeletion rejects deleting a cluster that already
	// completed registration — only pending registrations can be cancelled.
	ErrClusterNotPendingDeletion = errors.New("cluster is registered; revoke or decommission it instead")
)

// ClientManager provisions per-cluster OIDC identity (plan §5.3). Secrets
// only leave this seam toward the platform secret store (ESO delivery) —
// never toward the agent-facing API.
type ClientManager interface {
	// CreateClusterClient creates the cluster-<id> client (client-credentials
	// grant, hardcoded cluster_id claim) and returns its clientID.
	CreateClusterClient(ctx context.Context, clusterID string) (clientID string, err error)
	// ClusterClientSecret returns the client's generated secret for delivery
	// to the platform secret store.
	ClusterClientSecret(ctx context.Context, clientID string) (secret string, err error)
	// DisableClient revokes a cluster's identity (plan §5.3 revocation path).
	DisableClient(ctx context.Context, clientID string) error
	// CreateTunnelClient creates the tunnel-<id> client (client-credentials
	// grant, hardcoded cluster_id claim, audience inari-kubeproxy) for the
	// kubectl tunnel agent (plan §7.2) and returns its clientID. Its secret
	// is read via ClusterClientSecret like the agent client's.
	CreateTunnelClient(ctx context.Context, clusterID string) (clientID string, err error)
	// CreateClusterDexClient provisions the cluster-<id>-dex OIDC client
	// the cluster-local Dex federates against (operator sunset Phase 2) and
	// returns its clientID and generated secret — the secret is written to
	// the platform secret store (ESO delivery) and never persisted
	// server-side.
	CreateClusterDexClient(ctx context.Context, clusterID, dexIssuer string, audiences []string) (clientID, secret string, err error)
}

// TokenGenerator issues the plaintext bootstrap token (seam for tests).
type TokenGenerator interface {
	NewToken() (plaintext string, err error)
}

// InstanceLister enumerates the resource instances on a cluster (inventory
// module seam) so decommission can run the §10 ownership check and drain.
type InstanceLister interface {
	ListByCluster(ctx context.Context, orgID, clusterID string) ([]types.ResourceInstance, error)
}

// InstanceListerFunc adapts a function to InstanceLister.
type InstanceListerFunc func(ctx context.Context, orgID, clusterID string) ([]types.ResourceInstance, error)

// ListByCluster implements InstanceLister.
func (f InstanceListerFunc) ListByCluster(ctx context.Context, orgID, clusterID string) ([]types.ResourceInstance, error) {
	return f(ctx, orgID, clusterID)
}

type randomTokenGenerator struct{}

// NewToken returns a 256-bit base64url token. Only its SHA-256 hash is stored.
func (randomTokenGenerator) NewToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("clusterregistry: token rand: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// HashToken derives the stored form of a plaintext token.
func HashToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// Store is the PostgreSQL projection of cluster registry state.
type Store struct{}

func NewStore() *Store { return &Store{} }

const clusterCols = `id, org_id, name, kubernetes_version, distribution, oidc_issuer_url, labels, keycloak_client_id, state,
	capability_checksum, connected_at, last_seen_at, created_at, agent_version`

func scanCluster(row interface{ Scan(...any) error }) (*types.Cluster, error) {
	var c types.Cluster
	var labels []byte
	var agentVersion *string
	err := row.Scan(&c.ID, &c.OrgID, &c.Name, &c.KubernetesVersion, &c.Distribution, &c.OIDCIssuerURL, &labels, &c.KeycloakClientID,
		&c.State, &c.CapabilityChecksum, &c.ConnectedAt, &c.LastSeenAt, &c.CreatedAt, &agentVersion)
	if err != nil {
		return nil, err
	}
	if agentVersion != nil {
		c.AgentVersion = *agentVersion
	}
	if len(labels) > 0 {
		if err := json.Unmarshal(labels, &c.Labels); err != nil {
			return nil, fmt.Errorf("clusterregistry: labels: %w", err)
		}
	}
	return &c, nil
}

func (s *Store) CreateCluster(ctx context.Context, q db.Querier, c *types.Cluster) error {
	labels, err := json.Marshal(c.Labels)
	if err != nil {
		return err
	}
	// baseline_repo_id defaults to the org's default platform repo (Feature
	// A, plan §4: each cluster binds to exactly one baseline at
	// registration). NULL when the org has no registry row yet (cluster
	// created before the zone's repo); readers fall back to the org
	// default. Re-binding is an explicit BindClusterBaseline call.
	const sql = `INSERT INTO clusters (id, org_id, name, labels, state, baseline_repo_id)
	             SELECT $1,$2,$3,$4,$5,
	                (SELECT id FROM tenant_git_repos WHERE org_id = $2 AND is_default)
	             RETURNING ` + clusterCols
	row := q.QueryRow(ctx, sql, c.ID, c.OrgID, c.Name, labels, c.State)
	out, err := scanCluster(row)
	if db.IsUniqueViolation(err) {
		return ErrClusterNameTaken
	}
	if err != nil {
		return err
	}
	*c = *out
	return nil
}

// CountActiveClusters counts clusters that still consume a tenant slot.
// Terminal decommissioned/revoked records do not consume capacity.
func (s *Store) CountActiveClusters(ctx context.Context, q db.Querier, orgID string) (int64, error) {
	var count int64
	err := q.QueryRow(ctx, `SELECT count(*) FROM clusters WHERE org_id=$1 AND state NOT IN ($2,$3)`,
		orgID, types.ClusterStateDecommissioned, types.ClusterStateRevoked).Scan(&count)
	return count, err
}

func (s *Store) GetCluster(ctx context.Context, q db.Querier, id string) (*types.Cluster, error) {
	const sql = `SELECT ` + clusterCols + ` FROM clusters WHERE id = $1`
	c, err := scanCluster(q.QueryRow(ctx, sql, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrClusterNotFound
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Store) ListClusters(ctx context.Context, q db.Querier, orgID string) ([]types.Cluster, error) {
	const sql = `SELECT ` + clusterCols + ` FROM clusters WHERE org_id = $1 ORDER BY created_at`
	rows, err := q.Query(ctx, sql, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.Cluster
	for rows.Next() {
		c, err := scanCluster(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// ListClusterCandidates returns one stable SQL page before semantic IAM filtering.
func (s *Store) ListClusterCandidates(ctx context.Context, q db.Querier, orgID string, after *ClusterCursor, limit int) ([]types.Cluster, *ClusterCursor, error) {
	if limit < 1 || limit > semanticClusterPageSize {
		return nil, nil, fmt.Errorf("clusterregistry: candidate limit must be between 1 and %d", semanticClusterPageSize)
	}
	afterID := ""
	var afterCreatedAt time.Time
	if after != nil {
		if after.ID == "" || after.CreatedAt.IsZero() {
			return nil, nil, errors.New("clusterregistry: invalid candidate cursor")
		}
		afterID, afterCreatedAt = after.ID, after.CreatedAt
	}
	rows, err := q.Query(ctx, `SELECT `+clusterCols+` FROM clusters
		WHERE org_id=$1 AND ($2='' OR (created_at,id)>($3,$2))
		ORDER BY created_at,id LIMIT $4`, orgID, afterID, afterCreatedAt, limit+1)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	clusters := make([]types.Cluster, 0, limit+1)
	for rows.Next() {
		cluster, err := scanCluster(rows)
		if err != nil {
			return nil, nil, err
		}
		clusters = append(clusters, *cluster)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if len(clusters) <= limit {
		return clusters, nil, nil
	}
	next := &ClusterCursor{CreatedAt: clusters[limit-1].CreatedAt, ID: clusters[limit-1].ID}
	return clusters[:limit], next, nil
}

// DeleteCluster removes the cluster row; registration tokens cascade away.
func (s *Store) DeleteCluster(ctx context.Context, q db.Querier, id string) error {
	const sql = `DELETE FROM clusters WHERE id = $1`
	tag, err := q.Exec(ctx, sql, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrClusterNotFound
	}
	return nil
}

// BurnTokensForCluster marks every unconsumed registration token of the
// cluster as used, so a deleted cluster's leaked plaintext can never be
// replayed against a re-created record.
func (s *Store) BurnTokensForCluster(ctx context.Context, q db.Querier, clusterID string) error {
	const sql = `UPDATE registration_tokens SET used_at = now() WHERE cluster_id = $1 AND used_at IS NULL`
	_, err := q.Exec(ctx, sql, clusterID)
	return err
}

func (s *Store) SetState(ctx context.Context, q db.Querier, id string, state types.ClusterState) error {
	const sql = `UPDATE clusters SET state = $2 WHERE id = $1`
	tag, err := q.Exec(ctx, sql, id, state)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrClusterNotFound
	}
	return nil
}

// SetStateIf is a compare-and-swap state update: it only applies when the
// cluster is still in `from`, closing the TOCTOU window between validation
// and write in concurrent lifecycle transitions. Zero rows means the state
// changed underneath us (or the cluster is gone) — the caller maps that to
// ErrInvalidTransition.
func (s *Store) SetStateIf(ctx context.Context, q db.Querier, id string, from, to types.ClusterState) error {
	const sql = `UPDATE clusters SET state = $3 WHERE id = $1 AND state = $2`
	tag, err := q.Exec(ctx, sql, id, from, to)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: cluster no longer in state %s", ErrInvalidTransition, from)
	}
	return nil
}

func (s *Store) MarkRegistered(ctx context.Context, q db.Querier, id, clientID, k8sVersion, agentVersion string, labels map[string]string) error {
	raw, err := json.Marshal(labels)
	if err != nil {
		return err
	}
	const sql = `UPDATE clusters SET keycloak_client_id = $2, kubernetes_version = $3, labels = $4, agent_version = $5,
	             state = 'active', connected_at = now(), last_seen_at = now() WHERE id = $1`
	tag, err := q.Exec(ctx, sql, id, clientID, k8sVersion, raw, agentVersion)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrClusterNotFound
	}
	return nil
}

// SetMetadata records agent-reported cluster metadata (k8s distribution and
// OIDC issuer URL) used for IRSA-vs-web-identity decisions (plan §5.7).
func (s *Store) SetMetadata(ctx context.Context, q db.Querier, id, distribution, oidcIssuerURL string) error {
	const sql = `UPDATE clusters SET distribution = $2, oidc_issuer_url = $3 WHERE id = $1`
	tag, err := q.Exec(ctx, sql, id, distribution, oidcIssuerURL)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrClusterNotFound
	}
	return nil
}

func (s *Store) TouchLastSeen(ctx context.Context, q db.Querier, id string) error {
	const sql = `UPDATE clusters SET last_seen_at = now() WHERE id = $1`
	_, err := q.Exec(ctx, sql, id)
	return err
}

func (s *Store) SetCapabilityChecksum(ctx context.Context, q db.Querier, id, checksum string) error {
	const sql = `UPDATE clusters SET capability_checksum = $2 WHERE id = $1`
	_, err := q.Exec(ctx, sql, id, checksum)
	return err
}

func (s *Store) InsertToken(ctx context.Context, q db.Querier, t *types.RegistrationToken, tokenHash string) error {
	const sql = `INSERT INTO registration_tokens (cluster_id, token_hash, expires_at, created_by)
	             VALUES ($1,$2,$3,$4) RETURNING id, created_at`
	return q.QueryRow(ctx, sql, t.ClusterID, tokenHash, t.ExpiresAt, t.CreatedBy).
		Scan(&t.ID, &t.CreatedAt)
}

// ConsumeToken atomically validates and burns a token: it must exist, be
// unused, and be unexpired. The row is locked FOR UPDATE inside the caller's
// TX so replay races lose.
func (s *Store) ConsumeToken(ctx context.Context, q db.Querier, tokenHash string, now time.Time) (*types.RegistrationToken, error) {
	const sel = `SELECT id, cluster_id, expires_at, used_at, created_by, created_at
	             FROM registration_tokens WHERE token_hash = $1 FOR UPDATE`
	var t types.RegistrationToken
	err := q.QueryRow(ctx, sel, tokenHash).
		Scan(&t.ID, &t.ClusterID, &t.ExpiresAt, &t.UsedAt, &t.CreatedBy, &t.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrTokenInvalid
	}
	if err != nil {
		return nil, err
	}
	if t.UsedAt != nil {
		return nil, ErrTokenUsed
	}
	if now.After(t.ExpiresAt) {
		return nil, ErrTokenExpired
	}
	const upd = `UPDATE registration_tokens SET used_at = now() WHERE id = $1`
	if _, err := q.Exec(ctx, upd, t.ID); err != nil {
		return nil, err
	}
	return &t, nil
}

// ListActiveTokens returns a cluster's unconsumed, unexpired registration
// tokens (metadata only — hashes never leave the store).
func (s *Store) ListActiveTokens(ctx context.Context, q db.Querier, clusterID string, now time.Time) ([]types.RegistrationToken, error) {
	const sql = `SELECT id, cluster_id, expires_at, used_at, created_by, created_at
	             FROM registration_tokens
	             WHERE cluster_id = $1 AND used_at IS NULL AND expires_at > $2
	             ORDER BY created_at`
	rows, err := q.Query(ctx, sql, clusterID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.RegistrationToken
	for rows.Next() {
		var t types.RegistrationToken
		if err := rows.Scan(&t.ID, &t.ClusterID, &t.ExpiresAt, &t.UsedAt, &t.CreatedBy, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeToken burns an unconsumed token, reporting whether this call did
// the burn (false when already consumed or unknown).
func (s *Store) RevokeToken(ctx context.Context, q db.Querier, clusterID, tokenID string) (bool, error) {
	const sql = `UPDATE registration_tokens SET used_at = now()
	             WHERE id = $1 AND cluster_id = $2 AND used_at IS NULL`
	tag, err := q.Exec(ctx, sql, tokenID, clusterID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// TokenExists reports whether the token id belongs to the cluster.
func (s *Store) TokenExists(ctx context.Context, q db.Querier, clusterID, tokenID string) (bool, error) {
	const sql = `SELECT 1 FROM registration_tokens WHERE id = $1 AND cluster_id = $2`
	var one int
	err := q.QueryRow(ctx, sql, tokenID, clusterID).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// Service orchestrates cluster lifecycle: DB projection + audit + outbox in
// one TX, Keycloak identity via ClientManager.
type Service struct {
	db               *db.DB
	clients          ClientManager
	tokens           TokenGenerator
	store            *Store
	audit            *audit.Store
	instances        InstanceLister
	inventory        InventoryStore
	commands         CommandEnqueuer
	tokenTTL         time.Duration
	approvalRequired bool
	now              func() time.Time
	planLimits       planlimits.PlanLimitsProvider
	limitEvaluator   planlimits.Evaluator
	metering         planlimits.MeteringEventEmitter
	semanticAuthz    authz.SemanticAuthorizer
	grantProposals   clusterGrantProposalWriter
}

// InventoryStore is the inventory module seam for baseline repo operations
// (Feature A).
type InventoryStore interface {
	BindClusterBaseline(ctx context.Context, q db.Querier, clusterID, repoID string) error
	// BaselineRepo returns the repo slug for a repo ID.
	BaselineRepo(ctx context.Context, q db.Querier, clusterID string) (string, error)
}

// CommandEnqueuer enqueues an agent command (Feature A rebind).
type CommandEnqueuer interface {
	Enqueue(ctx context.Context, cmd *types.AgentCommand) error
}

func NewService(d *db.DB, clients ClientManager, store *Store, auditStore *audit.Store, tokenTTL time.Duration, approvalRequired bool) *Service {
	if tokenTTL <= 0 {
		tokenTTL = time.Hour
	}
	return &Service{
		db:               d,
		clients:          clients,
		tokens:           randomTokenGenerator{},
		store:            store,
		audit:            auditStore,
		tokenTTL:         tokenTTL,
		approvalRequired: approvalRequired,
		now:              time.Now,
	}
}

// WithPlanLimitsProvider attaches the generic tenant plan-limit lookup seam.
func (s *Service) WithPlanLimitsProvider(provider planlimits.PlanLimitsProvider) *Service {
	if provider != nil {
		s.planLimits = provider
		s.limitEvaluator = planlimits.NewEvaluator(provider, "")
	}
	return s
}

// WithLimitEvaluator attaches the shared generic enforcement evaluator.
func (s *Service) WithLimitEvaluator(evaluator planlimits.Evaluator) *Service {
	if evaluator != nil {
		s.limitEvaluator = evaluator
	}
	return s
}

func (s *Service) evaluateLimits(ctx context.Context, orgID string) (planlimits.Evaluation, error) {
	if s.limitEvaluator != nil {
		return s.limitEvaluator.Evaluate(ctx, orgID)
	}
	return planlimits.NewEvaluator(s.planLimits, "").Evaluate(ctx, orgID)
}

func (s *Service) WithMeteringEventEmitter(emitter planlimits.MeteringEventEmitter) *Service {
	if emitter != nil {
		s.metering = emitter
	}
	return s
}

// WithInstanceLister attaches the inventory seam used by DecommissionCluster
// for the §10 ownership check. Decommission without it drains nothing.
func (s *Service) WithInstanceLister(l InstanceLister) *Service {
	s.instances = l
	return s
}

// WithInventoryStore attaches the inventory store seam used by RebindBaseline
// (Feature A). Nil-safe: rebind without it fails with an explicit error.
func (s *Service) WithInventoryStore(inv InventoryStore) *Service {
	s.inventory = inv
	return s
}

// WithCommandEnqueuer attaches the agent command queue seam used by
// RebindBaseline to push gitops-config-update to the agent (Feature A).
func (s *Service) WithCommandEnqueuer(q CommandEnqueuer) *Service {
	s.commands = q
	return s
}

// RebindBaseline binds a cluster to a different platform-scope baseline repo.
// The repo must exist in the org's tenant_git_repos registry.
func (s *Service) RebindBaseline(ctx context.Context, actor, clusterID, repoID string) (*types.Cluster, error) {
	if s.inventory == nil {
		return nil, fmt.Errorf("clusterregistry: inventory store not configured")
	}
	c, err := s.store.GetCluster(ctx, s.db.Pool, clusterID)
	if err != nil {
		return nil, err
	}
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.inventory.BindClusterBaseline(ctx, tx, clusterID, repoID); err != nil {
			return err
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: c.OrgID, Actor: actor, Action: "cluster.baseline_rebound", ObjectType: "cluster", ObjectID: clusterID,
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, c.OrgID, types.EventClusterRegistered, types.ClusterPayload{
			OrgID: c.OrgID, ClusterID: clusterID, Name: c.Name,
		})
	})
	if err != nil {
		return nil, err
	}
	// Enqueue the gitops-config-update command so the agent rebinds without
	// reinstall. Best-effort: the command queue is durable and retries.
	if s.commands != nil {
		repo, err := s.inventory.BaselineRepo(ctx, s.db.Pool, clusterID)
		if err != nil {
			return nil, fmt.Errorf("clusterregistry: resolve baseline repo: %w", err)
		}
		if repo != "" {
			payload, _ := json.Marshal(map[string]string{"command_id": "rebind-" + clusterID, "baseline_repo": repo})
			if err := s.commands.Enqueue(ctx, &types.AgentCommand{
				ID:        "rebind-" + clusterID,
				ClusterID: clusterID,
				Type:      "inari.agent.gitops-config-update.v1",
				Payload:   payload,
			}); err != nil {
				return nil, fmt.Errorf("clusterregistry: enqueue rebind command: %w", err)
			}
		}
	}
	return s.store.GetCluster(ctx, s.db.Pool, clusterID)
}

// CreateCluster registers a new cluster record. With enrollment approval
// enabled the record starts pending_approval (double opt-in, plan §10) and
// tokens can only be consumed after ApproveCluster.
func (s *Service) CreateCluster(ctx context.Context, actor, orgID, name string, labels map[string]string) (*types.Cluster, error) {
	evaluation, err := s.evaluateLimits(ctx, orgID)
	if err != nil {
		return nil, err
	}
	state := types.ClusterStatePendingRegistration
	if s.approvalRequired {
		state = types.ClusterStatePendingApproval
	}
	c := &types.Cluster{
		ID:     "cluster:" + newUUID(),
		OrgID:  orgID,
		Name:   name,
		Labels: labels,
		State:  state,
	}
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if evaluation.MaxClusters() != nil {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "planlimits/clusters/"+orgID); err != nil {
				return err
			}
			current, err := s.store.CountActiveClusters(ctx, tx, orgID)
			if err != nil {
				return err
			}
			if err := evaluation.CheckQuota(planlimits.LimitClusters, current); err != nil {
				return err
			}
		}
		if err := s.store.CreateCluster(ctx, tx, c); err != nil {
			return err
		}
		if s.grantProposals != nil {
			if err := s.grantProposals.ProposeClusterRegistrationDefaults(ctx, tx, orgID, c.ID, actor); err != nil {
				return err
			}
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: orgID, Actor: actor, Action: "cluster.created", ObjectType: "cluster", ObjectID: c.ID,
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, orgID, types.EventClusterCreated, types.ClusterPayload{
			OrgID: orgID, ClusterID: c.ID, Name: name,
		})
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Service) ListClusters(ctx context.Context, orgID string) ([]types.Cluster, error) {
	return s.store.ListClusters(ctx, s.db.Pool, orgID)
}

func (s *Service) GetCluster(ctx context.Context, id string) (*types.Cluster, error) {
	return s.store.GetCluster(ctx, s.db.Pool, id)
}

// IssueToken mints a one-time TTL'd registration token; the plaintext is
// returned once and only its hash is persisted.
func (s *Service) IssueToken(ctx context.Context, actor, clusterID string) (plaintext string, _ *types.RegistrationToken, err error) {
	c, err := s.store.GetCluster(ctx, s.db.Pool, clusterID)
	if err != nil {
		return "", nil, err
	}
	if c.State == types.ClusterStateRevoked {
		return "", nil, ErrClusterRevoked
	}
	plaintext, err = s.tokens.NewToken()
	if err != nil {
		return "", nil, err
	}
	t := &types.RegistrationToken{
		ClusterID: clusterID,
		ExpiresAt: s.now().Add(s.tokenTTL),
		CreatedBy: actor,
	}
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.InsertToken(ctx, tx, t, HashToken(plaintext)); err != nil {
			return err
		}
		return s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: c.OrgID, Actor: actor, Action: "registration-token.issued", ObjectType: "cluster", ObjectID: clusterID,
			Payload: json.RawMessage(fmt.Sprintf(`{"tokenId":%q,"expiresAt":%q}`, t.ID, t.ExpiresAt.Format(time.RFC3339))),
		})
	})
	if err != nil {
		return "", nil, err
	}
	return plaintext, t, nil
}

// ListTokens returns the cluster's active (unconsumed, unexpired)
// registration tokens.
func (s *Service) ListTokens(ctx context.Context, clusterID string) ([]types.RegistrationToken, error) {
	return s.store.ListActiveTokens(ctx, s.db.Pool, clusterID, s.now())
}

// RevokeToken burns a registration token so it can no longer be exchanged.
// Idempotent: an already-burned token is a no-op; an unknown id 404s.
func (s *Service) RevokeToken(ctx context.Context, actor, clusterID, tokenID string) error {
	c, err := s.store.GetCluster(ctx, s.db.Pool, clusterID)
	if err != nil {
		return err
	}
	return s.db.WithTx(ctx, func(tx pgx.Tx) error {
		burned, err := s.store.RevokeToken(ctx, tx, clusterID, tokenID)
		if err != nil {
			return err
		}
		if !burned {
			exists, err := s.store.TokenExists(ctx, tx, clusterID, tokenID)
			if err != nil {
				return err
			}
			if !exists {
				return ErrTokenNotFound
			}
			return nil // already burned: revoke is idempotent
		}
		return s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: c.OrgID, Actor: actor, Action: "token.revoked", ObjectType: "registration_token", ObjectID: tokenID,
			Payload: json.RawMessage(fmt.Sprintf(`{"clusterId":%q}`, clusterID)),
		})
	})
}

// ApproveCluster completes the double opt-in: pending_approval →
// pending_registration so a token can be consumed.
func (s *Service) ApproveCluster(ctx context.Context, actor, clusterID string) (*types.Cluster, error) {
	c, err := s.store.GetCluster(ctx, s.db.Pool, clusterID)
	if err != nil {
		return nil, err
	}
	if c.State != types.ClusterStatePendingApproval {
		return nil, ErrClusterNotPending
	}
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.SetState(ctx, tx, clusterID, types.ClusterStatePendingRegistration); err != nil {
			return err
		}
		return s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: c.OrgID, Actor: actor, Action: "cluster.approved", ObjectType: "cluster", ObjectID: clusterID,
		})
	})
	if err != nil {
		return nil, err
	}
	c.State = types.ClusterStatePendingRegistration
	return c, nil
}

// RevokeCluster disables the Keycloak client and flips state to revoked;
// the agent can never reconnect (plan §5.3, §5.11).
func (s *Service) RevokeCluster(ctx context.Context, actor, clusterID string) error {
	c, err := s.store.GetCluster(ctx, s.db.Pool, clusterID)
	if err != nil {
		return err
	}
	// Disable the identity before the state flip (idempotent — retry-safe);
	// a post-commit failure would strand a revoked cluster with a live client.
	if c.KeycloakClientID != "" {
		if err := s.clients.DisableClient(ctx, c.KeycloakClientID); err != nil {
			return fmt.Errorf("clusterregistry: disable client: %w", err)
		}
	}
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.SetState(ctx, tx, clusterID, types.ClusterStateRevoked); err != nil {
			return err
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: c.OrgID, Actor: actor, Action: "cluster.revoked", ObjectType: "cluster", ObjectID: clusterID,
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, c.OrgID, types.EventClusterRevoked, types.ClusterPayload{
			OrgID: c.OrgID, ClusterID: clusterID,
		})
	})
	return err
}

// DeleteCluster cancels a pending registration: the cluster row is removed
// and any unconsumed registration tokens are burned in the same TX. Only
// pending clusters (pending_approval / pending_registration) can be deleted
// — a registered cluster has a live identity and must be revoked or
// decommissioned instead. Pending clusters never had a Keycloak client
// provisioned, so no identity teardown is needed.
func (s *Service) DeleteCluster(ctx context.Context, actor, clusterID string) error {
	c, err := s.store.GetCluster(ctx, s.db.Pool, clusterID)
	if err != nil {
		return err
	}
	if c.State != types.ClusterStatePendingApproval && c.State != types.ClusterStatePendingRegistration {
		return fmt.Errorf("%w (state: %s)", ErrClusterNotPendingDeletion, c.State)
	}
	return s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.BurnTokensForCluster(ctx, tx, clusterID); err != nil {
			return err
		}
		if err := s.store.DeleteCluster(ctx, tx, clusterID); err != nil {
			return err
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: c.OrgID, Actor: actor, Action: "cluster.deleted", ObjectType: "cluster", ObjectID: clusterID,
			Payload: json.RawMessage(fmt.Sprintf(`{"name":%q,"state":%q}`, c.Name, c.State)),
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, c.OrgID, types.EventClusterDeleted, types.ClusterPayload{
			OrgID: c.OrgID, ClusterID: clusterID, Name: c.Name,
		})
	})
}

// CordonCluster blocks new deploys while existing workloads keep running
// (plan §5.11): active/degraded → cordoned. The orchestrator only accepts
// active/degraded clusters, so cordon takes effect without deploy changes.
func (s *Service) CordonCluster(ctx context.Context, actor, clusterID string) (*types.Cluster, error) {
	return s.transition(ctx, actor, clusterID, types.ClusterStateCordoned, types.EventClusterCordoned, nil)
}

// UncordonCluster returns a cordoned cluster to service (cordoned → active).
func (s *Service) UncordonCluster(ctx context.Context, actor, clusterID string) (*types.Cluster, error) {
	return s.transition(ctx, actor, clusterID, types.ClusterStateActive, types.EventClusterUncordoned, nil)
}

// DecommissionCluster drains Inari-managed resources (ownership-checked per
// §10 — observe-only/ignored brownfield instances block the drain unless
// force is set), revokes the cluster's OIDC client, and archives the audit
// trail. A revoked cluster skips the drain (nothing can run there). Returns
// the drained instance IDs in reverse-dependency order.
func (s *Service) DecommissionCluster(ctx context.Context, actor, clusterID string, force bool) (*types.Cluster, []string, error) {
	c, err := s.store.GetCluster(ctx, s.db.Pool, clusterID)
	if err != nil {
		return nil, nil, err
	}
	var drained []string
	if c.State != types.ClusterStateRevoked && s.instances != nil {
		instances, err := s.instances.ListByCluster(ctx, c.OrgID, clusterID)
		if err != nil {
			return nil, nil, err
		}
		sort.Slice(instances, func(i, j int) bool { return instances[i].CreatedAt.Before(instances[j].CreatedAt) })
		drained, err = CheckDrainOwnership(instances, force)
		if err != nil {
			return nil, nil, err
		}
	}
	payload, _ := json.Marshal(struct {
		DrainedInstanceIDs []string `json:"drainedInstanceIds"`
		Force              bool     `json:"force"`
	}{DrainedInstanceIDs: drained, Force: force})
	// Disable the identity BEFORE the terminal state flip: DisableClient is
	// idempotent, so a failed transition can simply be retried — whereas a
	// post-commit failure would strand a decommissioned cluster with a live
	// client and no recovery path.
	if c.KeycloakClientID != "" {
		if err := s.clients.DisableClient(ctx, c.KeycloakClientID); err != nil {
			return nil, nil, fmt.Errorf("clusterregistry: disable client: %w", err)
		}
	}
	out, err := s.transition(ctx, actor, clusterID, types.ClusterStateDecommissioned, types.EventClusterDecommissioned, payload)
	if err != nil {
		return nil, nil, err
	}
	return out, drained, nil
}

// transition runs one lifecycle state change with audit + outbox in a TX.
func (s *Service) transition(ctx context.Context, actor, clusterID string, to types.ClusterState, event string, payload json.RawMessage) (*types.Cluster, error) {
	c, err := s.store.GetCluster(ctx, s.db.Pool, clusterID)
	if err != nil {
		return nil, err
	}
	if !CanClusterTransition(c.State, to) {
		return nil, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, c.State, to)
	}
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.SetStateIf(ctx, tx, clusterID, c.State, to); err != nil {
			return err
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: c.OrgID, Actor: actor, Action: event, ObjectType: "cluster", ObjectID: clusterID,
			Payload: payload,
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, c.OrgID, event, types.ClusterPayload{
			OrgID: c.OrgID, ClusterID: clusterID, Name: c.Name,
		})
	})
	if err != nil {
		return nil, err
	}
	c.State = to
	return c, nil
}

// PeekRegistrationToken validates a bootstrap token exactly like
// ConsumeRegistrationToken but WITHOUT burning it. The registration exchange
// peeks first so a failed external side effect (Keycloak client secret
// delivery) leaves the token consumable for a retry instead of stranding the
// agent until its deadline. Consume still revalidates in its TX, so a
// peek/consume race is safe.
func (s *Service) PeekRegistrationToken(ctx context.Context, plaintext string) (*types.Cluster, error) {
	const sel = `SELECT id, cluster_id, expires_at, used_at, created_by, created_at
	             FROM registration_tokens WHERE token_hash = $1`
	var t types.RegistrationToken
	err := s.db.Pool.QueryRow(ctx, sel, HashToken(plaintext)).
		Scan(&t.ID, &t.ClusterID, &t.ExpiresAt, &t.UsedAt, &t.CreatedBy, &t.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrTokenInvalid
	}
	if err != nil {
		return nil, err
	}
	if t.UsedAt != nil {
		return nil, ErrTokenUsed
	}
	if s.now().After(t.ExpiresAt) {
		return nil, ErrTokenExpired
	}
	c, err := s.store.GetCluster(ctx, s.db.Pool, t.ClusterID)
	if err != nil {
		return nil, err
	}
	switch c.State {
	case types.ClusterStateRevoked:
		return nil, ErrClusterRevoked
	case types.ClusterStatePendingApproval:
		return nil, ErrClusterNotPending
	}
	return c, nil
}

// ConsumeRegistrationToken validates and burns a bootstrap token, returning
// the cluster it was issued for. Used by the registration exchange only.
// Revoked or still-pending-approval clusters are rejected inside the TX so
// the token is NOT burned — the exchange can be retried after approval.
func (s *Service) ConsumeRegistrationToken(ctx context.Context, plaintext string) (*types.Cluster, error) {
	var cluster *types.Cluster
	err := s.db.WithTx(ctx, func(tx pgx.Tx) error {
		t, err := s.store.ConsumeToken(ctx, tx, HashToken(plaintext), s.now())
		if err != nil {
			return err
		}
		c, err := s.store.GetCluster(ctx, tx, t.ClusterID)
		if err != nil {
			return err
		}
		switch c.State {
		case types.ClusterStateRevoked:
			return ErrClusterRevoked
		case types.ClusterStatePendingApproval:
			return ErrClusterNotPending
		}
		cluster = c
		return nil
	})
	if err != nil {
		return nil, err
	}
	return cluster, nil
}

// MarkRegistered records the provisioned identity and reported metadata and
// flips the cluster active (registration exchange, plan §5.3 step 1).
func (s *Service) MarkRegistered(ctx context.Context, actor, clusterID, clientID, k8sVersion, agentVersion string, labels map[string]string) error {
	c, err := s.store.GetCluster(ctx, s.db.Pool, clusterID)
	if err != nil {
		return err
	}
	return s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.MarkRegistered(ctx, tx, clusterID, clientID, k8sVersion, agentVersion, labels); err != nil {
			return err
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: c.OrgID, Actor: actor, Action: "cluster.registered", ObjectType: "cluster", ObjectID: clusterID,
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, c.OrgID, types.EventClusterRegistered, types.ClusterPayload{
			OrgID: c.OrgID, ClusterID: clusterID, Name: c.Name,
		})
	})
}

// SetAgentVersion persists the agent-reported version from stream
// handshakes (fleet manager: upgrade channels + drift, plan §5.11).
func (s *Service) SetAgentVersion(ctx context.Context, clusterID, version string) error {
	const sql = `UPDATE clusters SET agent_version = $2 WHERE id = $1`
	_, err := s.db.Pool.Exec(ctx, sql, clusterID, version)
	return err
}

// RecordHeartbeat refreshes connection health for a connected agent.
func (s *Service) RecordHeartbeat(ctx context.Context, clusterID string) error {
	return s.store.TouchLastSeen(ctx, s.db.Pool, clusterID)
}

// SetMetadata records agent-reported distribution and OIDC issuer metadata.
func (s *Service) SetMetadata(ctx context.Context, clusterID, distribution, oidcIssuerURL string) error {
	return s.store.SetMetadata(ctx, s.db.Pool, clusterID, distribution, oidcIssuerURL)
}

// SetCapabilityChecksum stores the last acknowledged capability checksum
// (checksum-based resync input, plan §5.2).
func (s *Service) SetCapabilityChecksum(ctx context.Context, clusterID, checksum string) error {
	return s.store.SetCapabilityChecksum(ctx, s.db.Pool, clusterID, checksum)
}

func newUUID() string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", buf[0:4], buf[4:6], buf[6:8], buf[8:10], buf[10:16])
}
