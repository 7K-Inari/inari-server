package tenantzonefactory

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

var errSemanticZoneCursor = errors.New("tenantzonefactory: invalid semantic cursor")

type semanticZoneCursor struct {
	Version   int       `json:"v"`
	OrgID     string    `json:"orgId"`
	CreatedAt time.Time `json:"createdAt"`
	ID        string    `json:"id"`
}

func decodeSemanticZoneCursor(raw, orgID string) (*semanticZoneCursor, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 2048 {
		return nil, errSemanticZoneCursor
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, errSemanticZoneCursor
	}
	var cursor semanticZoneCursor
	if json.Unmarshal(decoded, &cursor) != nil || cursor.Version != 1 || cursor.OrgID != orgID || cursor.CreatedAt.IsZero() || cursor.ID == "" {
		return nil, errSemanticZoneCursor
	}
	return &cursor, nil
}

func (s *Store) ListSemanticCandidates(ctx context.Context, q db.Querier, orgID string, limit int, rawCursor string) ([]types.TenantZone, string, error) {
	if limit <= 0 || limit > semanticZoneMaxLimit {
		return nil, "", errors.New("tenantzonefactory: semantic candidate limit is invalid")
	}
	cursor, err := decodeSemanticZoneCursor(rawCursor, orgID)
	if err != nil {
		return nil, "", err
	}
	where := "owner_org_id=$1"
	args := []any{orgID}
	if cursor != nil {
		args = append(args, cursor.CreatedAt, cursor.ID)
		where += " AND (created_at > $2 OR (created_at = $2 AND id > $3))"
	}
	args = append(args, limit+1)
	rows, err := q.Query(ctx, `SELECT `+zoneCols+` FROM tenant_zones WHERE `+where+fmt.Sprintf(" ORDER BY created_at,id LIMIT $%d", len(args)), args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	candidates := []types.TenantZone{}
	for rows.Next() {
		zone, err := scanZone(rows)
		if err != nil {
			return nil, "", err
		}
		candidates = append(candidates, *zone)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(candidates) > limit {
		candidates = candidates[:limit]
		last := candidates[len(candidates)-1]
		raw, err := json.Marshal(semanticZoneCursor{Version: 1, OrgID: orgID, CreatedAt: last.CreatedAt.UTC(), ID: last.ID})
		if err != nil {
			return nil, "", err
		}
		next = base64.RawURLEncoding.EncodeToString(raw)
	}
	return candidates, next, nil
}
