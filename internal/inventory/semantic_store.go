package inventory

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

const (
	semanticInventoryDefaultLimit = 50
	semanticInventoryMaxLimit     = 100
	semanticCursorVersion         = 1
)

var errSemanticInventoryCursor = errors.New("inventory: invalid semantic cursor")

type semanticInstanceCursor struct {
	Version   int       `json:"v"`
	OrgID     string    `json:"orgId"`
	Cluster   string    `json:"cluster"`
	Item      string    `json:"item"`
	Health    string    `json:"health"`
	OwnerTeam string    `json:"ownerTeam"`
	CreatedAt time.Time `json:"createdAt"`
	ID        string    `json:"id"`
}

func encodeSemanticInstanceCursor(cursor semanticInstanceCursor) (string, error) {
	raw, err := json.Marshal(cursor)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func decodeSemanticInstanceCursor(raw string, orgID string, filters ListFilters) (*semanticInstanceCursor, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 2048 {
		return nil, errSemanticInventoryCursor
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, errSemanticInventoryCursor
	}
	var cursor semanticInstanceCursor
	if err := json.Unmarshal(decoded, &cursor); err != nil {
		return nil, errSemanticInventoryCursor
	}
	if cursor.Version != semanticCursorVersion || cursor.OrgID != orgID || cursor.Cluster != filters.ClusterID ||
		cursor.Item != filters.ItemID || cursor.Health != filters.Health || cursor.OwnerTeam != filters.OwnerTeam ||
		cursor.CreatedAt.IsZero() || cursor.ID == "" {
		return nil, errSemanticInventoryCursor
	}
	return &cursor, nil
}

func (s *Store) ListSemanticCandidates(ctx context.Context, q db.Querier, orgID string, filters ListFilters, limit int, rawCursor string) ([]types.ResourceInstance, string, error) {
	if limit <= 0 || limit > semanticInventoryMaxLimit {
		return nil, "", fmt.Errorf("inventory: semantic candidate limit %d is outside 1..%d", limit, semanticInventoryMaxLimit)
	}
	cursor, err := decodeSemanticInstanceCursor(rawCursor, orgID, filters)
	if err != nil {
		return nil, "", err
	}
	where := "org_id=$1 AND state <> 'deleting'"
	args := []any{orgID}
	addEq := func(field, value string) {
		if value == "" {
			return
		}
		args = append(args, value)
		where += fmt.Sprintf(" AND %s=$%d", field, len(args))
	}
	addEq("cluster_id", filters.ClusterID)
	addEq("catalog_item_id", filters.ItemID)
	addEq("health", filters.Health)
	addEq("owner_team", filters.OwnerTeam)
	if cursor != nil {
		args = append(args, cursor.CreatedAt, cursor.ID)
		where += fmt.Sprintf(" AND (created_at < $%d OR (created_at = $%d AND id < $%d))", len(args)-1, len(args)-1, len(args))
	}
	args = append(args, limit+1)
	query := `SELECT ` + instanceCols + ` FROM resource_instances WHERE ` + where +
		fmt.Sprintf(" ORDER BY created_at DESC,id DESC LIMIT $%d", len(args))
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	candidates := []types.ResourceInstance{}
	for rows.Next() {
		instance, err := scanInstance(rows)
		if err != nil {
			return nil, "", err
		}
		candidates = append(candidates, *instance)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(candidates) > limit {
		candidates = candidates[:limit]
		last := candidates[len(candidates)-1]
		next, err = encodeSemanticInstanceCursor(semanticInstanceCursor{
			Version: semanticCursorVersion, OrgID: orgID, Cluster: filters.ClusterID, Item: filters.ItemID,
			Health: filters.Health, OwnerTeam: filters.OwnerTeam, CreatedAt: last.CreatedAt.UTC(), ID: last.ID,
		})
		if err != nil {
			return nil, "", err
		}
	}
	return candidates, next, nil
}
