package rice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
	serverTypes "github.com/7K-Inari/inari-server/internal/types"
)

var (
	ErrNotFound         = errors.New("rice: proposal not found")
	ErrRevisionConflict = errors.New("rice: revision conflict")
	ErrFinalized        = errors.New("rice: finalized proposals are immutable")
	ErrIncomplete       = errors.New("rice: proposal is incomplete")
	ErrReachUnavailable = errors.New("rice: Reach source unavailable")
)

type RevisionConflictError struct{ CurrentRevision int64 }

func (e *RevisionConflictError) Error() string {
	return fmt.Sprintf("rice: revision conflict; current revision is %d", e.CurrentRevision)
}
func (e *RevisionConflictError) Unwrap() error { return ErrRevisionConflict }

type ReachEvaluation struct {
	Value              int64
	WindowStart        time.Time
	WindowEnd          time.Time
	SourceQueryVersion string
	AggregateAsOf      time.Time
	RuleVersion        string
}

type ReachEvaluator interface {
	EvaluateReach(ctx context.Context, ownerScope, orgID, population string, window adoption.Window) (ReachEvaluation, error)
}

type ReachSnapshot struct {
	Population         string          `json:"population"`
	OwnerScope         string          `json:"ownerScope"`
	OrgID              string          `json:"orgId,omitempty"`
	Window             adoption.Window `json:"window"`
	WindowStart        time.Time       `json:"windowStart"`
	WindowEnd          time.Time       `json:"windowEnd"`
	Value              int64           `json:"value"`
	SourceQueryVersion string          `json:"sourceQueryVersion"`
	AggregateAsOf      time.Time       `json:"aggregateAsOf"`
	EvaluatedAt        time.Time       `json:"evaluatedAt"`
	RuleVersion        string          `json:"ruleVersion"`
}

type Revision struct {
	Revision    int64          `json:"revision"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Status      string         `json:"status"`
	Reach       *ReachSnapshot `json:"reach,omitempty"`
	Impact      *float64       `json:"impact,omitempty"`
	Confidence  *int           `json:"confidence,omitempty"`
	Effort      *float64       `json:"effort,omitempty"`
	Score       *float64       `json:"score,omitempty"`
	ChangeKind  string         `json:"changeKind"`
	CreatedAt   time.Time      `json:"createdAt"`
}

type Proposal struct {
	ID              uuid.UUID `json:"id"`
	OwnerScope      string    `json:"ownerScope"`
	OrgID           string    `json:"orgId,omitempty"`
	Title           string    `json:"title"`
	Description     string    `json:"description"`
	Status          string    `json:"status"`
	CurrentRevision int64     `json:"currentRevision"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
	Head            Revision  `json:"head"`
}

type CreateInput struct {
	OwnerScope  string
	OrgID       string
	Title       string
	Description string
	Population  string
	Window      adoption.Window
	Actor       string
}

type Store struct {
	database  *db.DB
	audit     *audit.Store
	evaluator ReachEvaluator
	now       func() time.Time
}

func NewStore(database *db.DB, auditStore *audit.Store) *Store {
	return &Store{database: database, audit: auditStore, now: time.Now}
}

func (s *Store) WithReachEvaluator(evaluator ReachEvaluator) *Store {
	s.evaluator = evaluator
	return s
}

func (s *Store) Create(ctx context.Context, input CreateInput) (Proposal, error) {
	if err := validateOwner(input.OwnerScope, input.OrgID); err != nil {
		return Proposal{}, err
	}
	if err := validateMetadata(input.Title, input.Description); err != nil {
		return Proposal{}, err
	}
	reach, err := s.evaluateReach(ctx, input.OwnerScope, input.OrgID, input.Population, input.Window)
	if err != nil {
		return Proposal{}, err
	}
	now := s.now().UTC()
	proposal := Proposal{ID: uuid.New(), OwnerScope: input.OwnerScope, OrgID: input.OrgID, Title: input.Title,
		Description: input.Description, Status: "draft", CurrentRevision: 1, CreatedAt: now, UpdatedAt: now,
		Head: Revision{Revision: 1, Title: input.Title, Description: input.Description, Status: "draft",
			Reach: reach, ChangeKind: "proposal_created", CreatedAt: now}}
	err = s.database.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO rice_proposals
			(id,owner_scope,org_id,title,description,status,current_revision,created_at,updated_at)
			VALUES ($1,$2,NULLIF($3,''),$4,$5,'draft',1,$6,$6)`, proposal.ID, proposal.OwnerScope, proposal.OrgID,
			proposal.Title, proposal.Description, now); err != nil {
			return fmt.Errorf("rice: insert proposal: %w", err)
		}
		if err := insertRevisionTx(ctx, tx, proposal.ID, proposal.Head); err != nil {
			return err
		}
		return s.insertAuditTx(ctx, tx, proposal, input.Actor, proposal.Head)
	})
	if err != nil {
		return Proposal{}, err
	}
	return proposal, nil
}

func (s *Store) Get(ctx context.Context, ownerScope, orgID string, id uuid.UUID) (Proposal, error) {
	return getProposal(ctx, s.database.Pool, ownerScope, orgID, id, false)
}

func (s *Store) UpdateDraft(ctx context.Context, ownerScope, orgID string, id uuid.UUID, expected int64, title, description, actor string) (Proposal, error) {
	if err := validateMetadata(title, description); err != nil {
		return Proposal{}, err
	}
	return s.mutate(ctx, ownerScope, orgID, id, expected, actor, "draft_updated", func(proposal *Proposal) error {
		proposal.Head.Title = title
		proposal.Head.Description = description
		return nil
	})
}

func (s *Store) RefreshReach(ctx context.Context, ownerScope, orgID string, id uuid.UUID, expected int64, population string, window adoption.Window, actor string) (Proposal, error) {
	return s.mutate(ctx, ownerScope, orgID, id, expected, actor, "reach_refreshed", func(proposal *Proposal) error {
		reach, err := s.evaluateReach(ctx, ownerScope, orgID, population, window)
		if err != nil {
			return err
		}
		proposal.Head.Reach = reach
		return nil
	})
}

func (s *Store) UpdateScores(ctx context.Context, ownerScope, orgID string, id uuid.UUID, expected int64, impact float64, confidence int, effort float64, actor string) (Proposal, error) {
	if err := ValidateScores(impact, confidence, effort); err != nil {
		return Proposal{}, err
	}
	return s.mutate(ctx, ownerScope, orgID, id, expected, actor, "scores_updated", func(proposal *Proposal) error {
		proposal.Head.Impact = ptr(impact)
		proposal.Head.Confidence = ptr(confidence)
		proposal.Head.Effort = ptr(effort)
		return nil
	})
}

func (s *Store) Finalize(ctx context.Context, ownerScope, orgID string, id uuid.UUID, expected int64, actor string) (Proposal, error) {
	return s.mutate(ctx, ownerScope, orgID, id, expected, actor, "finalized", func(proposal *Proposal) error {
		if proposal.Head.Reach == nil || proposal.Head.Impact == nil || proposal.Head.Confidence == nil || proposal.Head.Effort == nil {
			return ErrIncomplete
		}
		proposal.Head.Status = "finalized"
		return nil
	})
}

func (s *Store) mutate(ctx context.Context, ownerScope, orgID string, id uuid.UUID, expected int64, actor, changeKind string, fn func(*Proposal) error) (Proposal, error) {
	var result Proposal
	err := s.database.WithTx(ctx, func(tx pgx.Tx) error {
		current, err := getProposal(ctx, tx, ownerScope, orgID, id, true)
		if err != nil {
			return err
		}
		if current.Status == "finalized" {
			return ErrFinalized
		}
		if current.CurrentRevision != expected {
			return &RevisionConflictError{CurrentRevision: current.CurrentRevision}
		}
		next := current
		next.Head = cloneRevision(current.Head)
		next.Head.Revision = current.CurrentRevision + 1
		next.Head.ChangeKind = changeKind
		next.Head.CreatedAt = s.now().UTC()
		if err := fn(&next); err != nil {
			return err
		}
		next.Title = next.Head.Title
		next.Description = next.Head.Description
		next.Status = next.Head.Status
		next.CurrentRevision = next.Head.Revision
		next.UpdatedAt = next.Head.CreatedAt
		if next.Head.Reach != nil && next.Head.Impact != nil && next.Head.Confidence != nil && next.Head.Effort != nil {
			next.Head.Score = ptr(CalculateScore(next.Head.Reach.Value, *next.Head.Impact, *next.Head.Confidence, *next.Head.Effort))
		} else {
			next.Head.Score = nil
		}
		if err := insertRevisionTx(ctx, tx, id, next.Head); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE rice_proposals SET title=$2,description=$3,status=$4,current_revision=$5,updated_at=$6
			WHERE id=$1`, id, next.Title, next.Description, next.Status, next.CurrentRevision, next.UpdatedAt); err != nil {
			return fmt.Errorf("rice: update proposal head: %w", err)
		}
		if err := s.insertAuditTx(ctx, tx, next, actor, next.Head); err != nil {
			return err
		}
		result = next
		return nil
	})
	if err != nil {
		return Proposal{}, err
	}
	return result, nil
}

func (s *Store) evaluateReach(ctx context.Context, ownerScope, orgID, population string, window adoption.Window) (*ReachSnapshot, error) {
	if s.evaluator == nil {
		return nil, ErrReachUnavailable
	}
	if population != "active_users" && population != "active_organizations" && population != "active_clusters" {
		return nil, fmt.Errorf("rice: invalid Reach population %q", population)
	}
	if _, err := window.Duration(); err != nil {
		return nil, err
	}
	evaluation, err := s.evaluator.EvaluateReach(ctx, ownerScope, orgID, population, window)
	if err != nil {
		if errors.Is(err, ErrReachUnavailable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrReachUnavailable, err)
	}
	if evaluation.Value < 0 || evaluation.WindowStart.IsZero() || evaluation.WindowEnd.IsZero() ||
		!evaluation.WindowStart.Before(evaluation.WindowEnd) || evaluation.AggregateAsOf.IsZero() ||
		evaluation.SourceQueryVersion == "" || evaluation.RuleVersion == "" {
		return nil, fmt.Errorf("%w: incomplete evaluation", ErrReachUnavailable)
	}
	return &ReachSnapshot{Population: population, OwnerScope: ownerScope, OrgID: orgID, Window: window,
		WindowStart: evaluation.WindowStart.UTC(), WindowEnd: evaluation.WindowEnd.UTC(), Value: evaluation.Value,
		SourceQueryVersion: evaluation.SourceQueryVersion, AggregateAsOf: evaluation.AggregateAsOf.UTC(),
		EvaluatedAt: s.now().UTC(), RuleVersion: evaluation.RuleVersion}, nil
}

func insertRevisionTx(ctx context.Context, tx pgx.Tx, proposalID uuid.UUID, revision Revision) error {
	if _, err := tx.Exec(ctx, `INSERT INTO rice_revisions
		(proposal_id,revision,title,description,status,impact,confidence,effort,score,change_kind,created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, proposalID, revision.Revision, revision.Title, revision.Description,
		revision.Status, valueOrNil(revision.Impact), valueOrNil(revision.Confidence), valueOrNil(revision.Effort),
		valueOrNil(revision.Score), revision.ChangeKind, revision.CreatedAt); err != nil {
		return fmt.Errorf("rice: insert revision: %w", err)
	}
	if revision.Reach == nil {
		return nil
	}
	r := revision.Reach
	if _, err := tx.Exec(ctx, `INSERT INTO rice_reach_snapshots
		(proposal_id,revision,population,owner_scope,org_id,window_key,window_start,window_end,value,
		 source_query_version,aggregate_as_of,evaluated_at,rule_version)
		VALUES ($1,$2,$3,$4,NULLIF($5,''),$6,$7,$8,$9,$10,$11,$12,$13)`, proposalID, revision.Revision,
		r.Population, r.OwnerScope, r.OrgID, string(r.Window), r.WindowStart, r.WindowEnd, r.Value,
		r.SourceQueryVersion, r.AggregateAsOf, r.EvaluatedAt, r.RuleVersion); err != nil {
		return fmt.Errorf("rice: insert Reach snapshot: %w", err)
	}
	return nil
}

func (s *Store) insertAuditTx(ctx context.Context, tx pgx.Tx, proposal Proposal, actor string, revision Revision) error {
	orgID := proposal.OrgID
	if orgID == "" {
		orgID = "platform"
	}
	payload, _ := json.Marshal(map[string]any{"revision": revision.Revision})
	auditStore := s.audit
	if auditStore == nil {
		auditStore = audit.NewStore()
	}
	return auditStore.Record(ctx, tx, &serverTypes.AuditEvent{
		OrgID: orgID, Actor: actor, Action: "rice." + revision.ChangeKind,
		ObjectType: "rice_proposal", ObjectID: proposal.ID.String(), Payload: payload,
	})
}

func getProposal(ctx context.Context, q db.Querier, ownerScope, orgID string, id uuid.UUID, forUpdate bool) (Proposal, error) {
	if err := validateOwner(ownerScope, orgID); err != nil {
		return Proposal{}, ErrNotFound
	}
	query := `SELECT id,owner_scope,COALESCE(org_id,''),title,description,status,current_revision,created_at,updated_at
		FROM rice_proposals WHERE id=$1 AND owner_scope=$2
		  AND ((owner_scope='organization' AND org_id=$3) OR (owner_scope='instance' AND org_id IS NULL))`
	if forUpdate {
		query += " FOR UPDATE"
	}
	var proposal Proposal
	err := q.QueryRow(ctx, query, id, ownerScope, orgID).Scan(&proposal.ID, &proposal.OwnerScope, &proposal.OrgID,
		&proposal.Title, &proposal.Description, &proposal.Status, &proposal.CurrentRevision, &proposal.CreatedAt, &proposal.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Proposal{}, ErrNotFound
	}
	if err != nil {
		return Proposal{}, fmt.Errorf("rice: read proposal: %w", err)
	}
	proposal.Head, err = getRevision(ctx, q, id, proposal.CurrentRevision)
	if err != nil {
		return Proposal{}, err
	}
	return proposal, nil
}

func (s *Store) RevisionsPage(ctx context.Context, ownerScope, orgID string, id uuid.UUID, after int64, limit int) ([]Revision, string, error) {
	if err := validateOwner(ownerScope, orgID); err != nil || after < 0 || limit < 1 || limit > 100 {
		return nil, "", ErrNotFound
	}
	var exists bool
	if err := s.database.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM rice_proposals WHERE id=$1 AND owner_scope=$2
		AND ((owner_scope='organization' AND org_id=$3) OR (owner_scope='instance' AND org_id IS NULL)))`, id, ownerScope, orgID).Scan(&exists); err != nil {
		return nil, "", err
	}
	if !exists {
		return nil, "", ErrNotFound
	}
	rows, err := s.database.Pool.Query(ctx, `SELECT r.revision,r.title,r.description,r.status,r.impact::text,r.confidence,r.effort::text,r.score::text,
		r.change_kind,r.created_at,s.population,s.owner_scope,s.org_id,s.window_key,s.window_start,s.window_end,s.value,
		s.source_query_version,s.aggregate_as_of,s.evaluated_at,s.rule_version
		FROM rice_revisions r LEFT JOIN rice_reach_snapshots s ON s.proposal_id=r.proposal_id AND s.revision=r.revision
		WHERE r.proposal_id=$1 AND r.revision>$2 ORDER BY r.revision LIMIT $3`, id, after, limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	items := []Revision{}
	for rows.Next() {
		revision, err := scanRevision(rows)
		if err != nil {
			return nil, "", err
		}
		items = append(items, revision)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(items) > limit {
		items = items[:limit]
		next = strconv.FormatInt(items[len(items)-1].Revision, 10)
	}
	return items, next, nil
}

// ProposalOwner resolves ownership for an already platform-authorized caller.
// Normal organization reads and mutations continue to require exact ownership.
func (s *Store) ProposalOwner(ctx context.Context, id uuid.UUID) (string, string, error) {
	var scope, orgID string
	err := s.database.Pool.QueryRow(ctx, `SELECT owner_scope,COALESCE(org_id,'') FROM rice_proposals WHERE id=$1`, id).Scan(&scope, &orgID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", fmt.Errorf("rice: read proposal ownership: %w", err)
	}
	return scope, orgID, nil
}

func getRevision(ctx context.Context, q db.Querier, proposalID uuid.UUID, number int64) (Revision, error) {
	row := q.QueryRow(ctx, `SELECT r.revision,r.title,r.description,r.status,r.impact::text,r.confidence,r.effort::text,r.score::text,
		r.change_kind,r.created_at,s.population,s.owner_scope,s.org_id,s.window_key,s.window_start,s.window_end,s.value,
		s.source_query_version,s.aggregate_as_of,s.evaluated_at,s.rule_version
		FROM rice_revisions r LEFT JOIN rice_reach_snapshots s ON s.proposal_id=r.proposal_id AND s.revision=r.revision
		WHERE r.proposal_id=$1 AND r.revision=$2`, proposalID, number)
	revision, err := scanRevision(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Revision{}, ErrNotFound
	}
	return revision, err
}

type revisionScanner interface {
	Scan(dest ...any) error
}

func scanRevision(row revisionScanner) (Revision, error) {
	var revision Revision
	var impactText, effortText, scoreText *string
	var population, reachScope, reachOrg, reachWindow, sourceVersion, ruleVersion *string
	var windowStart, windowEnd, aggregateAsOf, evaluatedAt *time.Time
	var reachValue *int64
	err := row.Scan(&revision.Revision, &revision.Title,
		&revision.Description, &revision.Status, &impactText, &revision.Confidence, &effortText, &scoreText,
		&revision.ChangeKind, &revision.CreatedAt, &population, &reachScope, &reachOrg, &reachWindow,
		&windowStart, &windowEnd, &reachValue, &sourceVersion, &aggregateAsOf, &evaluatedAt, &ruleVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return Revision{}, ErrNotFound
	}
	if err != nil {
		return Revision{}, fmt.Errorf("rice: read revision: %w", err)
	}
	var errParse error
	if revision.Impact, errParse = parseFloatPointer(impactText); errParse != nil {
		return Revision{}, errParse
	}
	if revision.Effort, errParse = parseFloatPointer(effortText); errParse != nil {
		return Revision{}, errParse
	}
	if revision.Score, errParse = parseFloatPointer(scoreText); errParse != nil {
		return Revision{}, errParse
	}
	if population != nil {
		revision.Reach = &ReachSnapshot{Population: *population, OwnerScope: value(reachScope), OrgID: value(reachOrg),
			Window: adoption.Window(value(reachWindow)), WindowStart: value(windowStart), WindowEnd: value(windowEnd),
			Value: value(reachValue), SourceQueryVersion: value(sourceVersion), AggregateAsOf: value(aggregateAsOf),
			EvaluatedAt: value(evaluatedAt), RuleVersion: value(ruleVersion)}
	}
	return revision, nil
}

func parseFloatPointer(raw *string) (*float64, error) {
	if raw == nil {
		return nil, nil
	}
	value, err := strconv.ParseFloat(*raw, 64)
	if err != nil {
		return nil, fmt.Errorf("rice: decode numeric value: %w", err)
	}
	return &value, nil
}

func cloneRevision(revision Revision) Revision {
	cloned := revision
	if revision.Reach != nil {
		reach := *revision.Reach
		cloned.Reach = &reach
	}
	cloned.Impact = clonePointer(revision.Impact)
	cloned.Confidence = clonePointer(revision.Confidence)
	cloned.Effort = clonePointer(revision.Effort)
	cloned.Score = clonePointer(revision.Score)
	return cloned
}

func validateOwner(scope, orgID string) error {
	if scope == "organization" && orgID != "" || scope == "instance" && orgID == "" {
		return nil
	}
	return fmt.Errorf("rice: invalid owner scope and organization")
}

func validateMetadata(title, description string) error {
	if !utf8.ValidString(title) || !utf8.ValidString(description) ||
		strings.ContainsRune(title, '\x00') || strings.ContainsRune(description, '\x00') {
		return fmt.Errorf("rice: metadata contains invalid text")
	}
	if strings.TrimSpace(title) == "" || utf8.RuneCountInString(title) > 160 || utf8.RuneCountInString(description) > 4000 {
		return fmt.Errorf("rice: title must be 1..160 characters and description at most 4000")
	}
	return nil
}

func ptr[T any](v T) *T { return &v }
func clonePointer[T any](v *T) *T {
	if v == nil {
		return nil
	}
	return ptr(*v)
}
func valueOrNil[T any](v *T) any {
	if v == nil {
		return nil
	}
	return *v
}
func value[T any](v *T) T {
	if v == nil {
		var zero T
		return zero
	}
	return *v
}
