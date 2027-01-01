package rice

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/7K-Inari/inari-server/internal/adoption"
)

var ErrInvalidListQuery = errors.New("rice: invalid list query")

// ListPage returns complete current heads in one bounded query. Empty
// ownerScope is reserved for an already platform-authorized listing; every row
// still returns its exact ownership for subsequent mutations.
func (s *Store) ListPage(ctx context.Context, ownerScope, orgID, status, after string, limit int) ([]Proposal, string, error) {
	if limit < 1 || limit > 100 || status != "" && status != "draft" && status != "finalized" {
		return nil, "", fmt.Errorf("%w: invalid page or status", ErrInvalidListQuery)
	}
	if ownerScope == "" {
		if orgID != "" {
			return nil, "", fmt.Errorf("%w: organization filter requires organization owner scope", ErrInvalidListQuery)
		}
	} else if err := validateOwner(ownerScope, orgID); err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrInvalidListQuery, err)
	}
	afterID := uuid.Nil
	if after != "" {
		parsed, err := uuid.Parse(after)
		if err != nil {
			return nil, "", fmt.Errorf("%w: invalid cursor", ErrInvalidListQuery)
		}
		afterID = parsed
	}
	rows, err := s.database.Pool.Query(ctx, `SELECT p.id,p.owner_scope,COALESCE(p.org_id,''),p.title,p.description,p.status,p.current_revision,p.created_at,p.updated_at,
		r.revision,r.title,r.description,r.status,r.impact::text,r.confidence,r.effort::text,r.score::text,r.change_kind,r.created_at,
		s.population,s.owner_scope,s.org_id,s.window_key,s.window_start,s.window_end,s.value,s.source_query_version,s.aggregate_as_of,s.evaluated_at,s.rule_version
		FROM rice_proposals p JOIN rice_revisions r ON r.proposal_id=p.id AND r.revision=p.current_revision
		LEFT JOIN rice_reach_snapshots s ON s.proposal_id=r.proposal_id AND s.revision=r.revision
		WHERE ($1='' OR p.owner_scope=$1) AND ($1<>'organization' OR p.org_id=$2) AND ($3='' OR p.status=$3)
		  AND ($4='' OR p.id>$5) ORDER BY p.id LIMIT $6`, ownerScope, orgID, status, after, afterID, limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	items := []Proposal{}
	for rows.Next() {
		var proposal Proposal
		var impactText, effortText, scoreText *string
		var population, reachScope, reachOrg, reachWindow, sourceVersion, ruleVersion *string
		var windowStart, windowEnd, aggregateAsOf, evaluatedAt *time.Time
		var reachValue *int64
		head := &proposal.Head
		if err := rows.Scan(&proposal.ID, &proposal.OwnerScope, &proposal.OrgID, &proposal.Title, &proposal.Description, &proposal.Status,
			&proposal.CurrentRevision, &proposal.CreatedAt, &proposal.UpdatedAt, &head.Revision, &head.Title, &head.Description, &head.Status,
			&impactText, &head.Confidence, &effortText, &scoreText, &head.ChangeKind, &head.CreatedAt, &population, &reachScope, &reachOrg,
			&reachWindow, &windowStart, &windowEnd, &reachValue, &sourceVersion, &aggregateAsOf, &evaluatedAt, &ruleVersion); err != nil {
			return nil, "", err
		}
		var errParse error
		if head.Impact, errParse = parseFloatPointer(impactText); errParse != nil {
			return nil, "", errParse
		}
		if head.Effort, errParse = parseFloatPointer(effortText); errParse != nil {
			return nil, "", errParse
		}
		if head.Score, errParse = parseFloatPointer(scoreText); errParse != nil {
			return nil, "", errParse
		}
		if population != nil {
			head.Reach = &ReachSnapshot{Population: *population, OwnerScope: value(reachScope), OrgID: value(reachOrg),
				Window: adoption.Window(value(reachWindow)), WindowStart: value(windowStart), WindowEnd: value(windowEnd),
				Value: value(reachValue), SourceQueryVersion: value(sourceVersion), AggregateAsOf: value(aggregateAsOf),
				EvaluatedAt: value(evaluatedAt), RuleVersion: value(ruleVersion)}
		}
		items = append(items, proposal)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(items) > limit {
		items = items[:limit]
		next = items[len(items)-1].ID.String()
	}
	return items, next, nil
}
