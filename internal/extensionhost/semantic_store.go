package extensionhost

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

var errSemanticExtensionCursor = errors.New("extensionhost: invalid semantic cursor")

type semanticExtensionCursor struct {
	Version int    `json:"v"`
	OrgID   string `json:"orgId"`
	UIOnly  bool   `json:"uiOnly"`
	Name    string `json:"name"`
	ID      string `json:"id"`
}

func (s *Store) listSemanticCandidates(ctx context.Context, q db.Querier, orgID string, uiOnly bool, limit int, rawCursor string) ([]types.Extension, string, error) {
	if limit <= 0 || limit > semanticExtensionMaxLimit {
		return nil, "", errors.New("extensionhost: semantic candidate limit is invalid")
	}
	var cursor *semanticExtensionCursor
	if rawCursor != "" {
		if len(rawCursor) > 2048 {
			return nil, "", errSemanticExtensionCursor
		}
		decoded, err := base64.RawURLEncoding.DecodeString(rawCursor)
		if err != nil {
			return nil, "", errSemanticExtensionCursor
		}
		var value semanticExtensionCursor
		if json.Unmarshal(decoded, &value) != nil || value.Version != 1 || value.OrgID != orgID || value.UIOnly != uiOnly || value.Name == "" || value.ID == "" {
			return nil, "", errSemanticExtensionCursor
		}
		cursor = &value
	}
	where := "org_id=$1"
	args := []any{orgID}
	if uiOnly {
		where += " AND ui IS NOT NULL"
	}
	if cursor != nil {
		args = append(args, cursor.Name, cursor.ID)
		where += " AND (name > $2 OR (name = $2 AND id > $3))"
	}
	args = append(args, limit+1)
	rows, err := q.Query(ctx, `SELECT `+extCols+` FROM extensions WHERE `+where+fmt.Sprintf(" ORDER BY name,id LIMIT $%d", len(args)), args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	candidates := []types.Extension{}
	for rows.Next() {
		extension, err := scanExtension(rows)
		if err != nil {
			return nil, "", err
		}
		candidates = append(candidates, *extension)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(candidates) > limit {
		candidates = candidates[:limit]
		last := candidates[len(candidates)-1]
		raw, err := json.Marshal(semanticExtensionCursor{Version: 1, OrgID: orgID, UIOnly: uiOnly, Name: last.Name, ID: last.ID})
		if err != nil {
			return nil, "", err
		}
		next = base64.RawURLEncoding.EncodeToString(raw)
	}
	return candidates, next, nil
}
