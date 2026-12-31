package policyservice

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

var errSemanticPolicyCursor = errors.New("policyservice: invalid semantic cursor")

type semanticPolicyCursor struct {
	Version   int       `json:"v"`
	Kind      string    `json:"kind"`
	OrgID     string    `json:"orgId"`
	Scope     string    `json:"scope"`
	CreatedAt time.Time `json:"createdAt"`
	ID        string    `json:"id"`
}

func (s *Store) listSemanticCandidates(ctx context.Context, q db.Querier, kind, orgID, scope string, limit int, rawCursor string) ([]any, string, error) {
	if limit <= 0 || limit > 100 {
		return nil, "", errors.New("policyservice: semantic candidate limit is invalid")
	}
	if rawCursor != "" {
		if len(rawCursor) > 2048 {
			return nil, "", errSemanticPolicyCursor
		}
		decoded, err := base64.RawURLEncoding.DecodeString(rawCursor)
		if err != nil {
			return nil, "", errSemanticPolicyCursor
		}
		var cursor semanticPolicyCursor
		if json.Unmarshal(decoded, &cursor) != nil || cursor.Version != 1 || cursor.Kind != kind || cursor.OrgID != orgID || cursor.Scope != scope || cursor.CreatedAt.IsZero() || cursor.ID == "" {
			return nil, "", errSemanticPolicyCursor
		}
	}
	var columns, table, where string
	args := []any{}
	switch kind {
	case "policies", "policy_packs":
		columns, table = policyCols, "policies"
		if kind == "policy_packs" {
			columns, table = packCols, "policy_packs"
		}
		where = "(org_id=$1 OR org_id IS NULL)"
		args = append(args, orgID)
	case "exemptions":
		columns, table, where = exemptionCols, "exemptions", "org_id=$1"
		args = append(args, orgID)
	case "policy_assignments":
		columns, table, where = assignmentCols, "policy_assignments", "pack_id=$1"
		args = append(args, scope)
	default:
		return nil, "", errors.New("policyservice: unknown semantic candidate kind")
	}
	if rawCursor != "" {
		var cursor semanticPolicyCursor
		decoded, _ := base64.RawURLEncoding.DecodeString(rawCursor)
		_ = json.Unmarshal(decoded, &cursor)
		args = append(args, cursor.CreatedAt, cursor.ID)
		where += fmt.Sprintf(" AND (created_at > $%d OR (created_at = $%d AND id > $%d))", len(args)-1, len(args)-1, len(args))
	}
	args = append(args, limit+1)
	rows, err := q.Query(ctx, `SELECT `+columns+` FROM `+table+` WHERE `+where+fmt.Sprintf(" ORDER BY created_at,id LIMIT $%d", len(args)), args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	candidates := []any{}
	for rows.Next() {
		switch kind {
		case "policies":
			value, err := scanPolicy(rows)
			if err != nil {
				return nil, "", err
			}
			candidates = append(candidates, *value)
		case "policy_packs":
			value, err := scanPack(rows)
			if err != nil {
				return nil, "", err
			}
			candidates = append(candidates, *value)
		case "exemptions":
			value, err := scanExemption(rows)
			if err != nil {
				return nil, "", err
			}
			candidates = append(candidates, *value)
		case "policy_assignments":
			var value types.PolicyAssignment
			if err := rows.Scan(&value.ID, &value.PackID, &value.TargetType, &value.TargetID, &value.State, &value.CreatedAt); err != nil {
				return nil, "", err
			}
			candidates = append(candidates, value)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(candidates) > limit {
		candidates = candidates[:limit]
		last := candidates[len(candidates)-1]
		var createdAt time.Time
		var id string
		switch value := last.(type) {
		case types.Policy:
			createdAt, id = value.CreatedAt, value.ID
		case types.PolicyPack:
			createdAt, id = value.CreatedAt, value.ID
		case types.Exemption:
			createdAt, id = value.CreatedAt, value.ID
		case types.PolicyAssignment:
			createdAt, id = value.CreatedAt, value.ID
		}
		raw, err := json.Marshal(semanticPolicyCursor{Version: 1, Kind: kind, OrgID: orgID, Scope: scope, CreatedAt: createdAt.UTC(), ID: id})
		if err != nil {
			return nil, "", err
		}
		next = base64.RawURLEncoding.EncodeToString(raw)
	}
	return candidates, next, nil
}
