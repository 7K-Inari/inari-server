package secretstores

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

var errSemanticSecretStoreCursor = errors.New("secretstores: invalid semantic cursor")

type semanticSecretStoreCursor struct {
	Version int    `json:"v"`
	OrgID   string `json:"orgId"`
	Scope   string `json:"scope"`
	Name    string `json:"name"`
	ID      string `json:"id"`
}

func decodeSemanticSecretStoreCursor(raw, orgID string) (*semanticSecretStoreCursor, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 2048 {
		return nil, errSemanticSecretStoreCursor
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, errSemanticSecretStoreCursor
	}
	var cursor semanticSecretStoreCursor
	if json.Unmarshal(decoded, &cursor) != nil || cursor.Version != 1 || cursor.OrgID != orgID || cursor.Scope == "" || cursor.Name == "" || cursor.ID == "" {
		return nil, errSemanticSecretStoreCursor
	}
	return &cursor, nil
}

func (s *Store) ListSemanticCandidates(ctx context.Context, q db.Querier, orgID string, limit int, rawCursor string) ([]types.SecretStore, string, error) {
	if limit <= 0 || limit > semanticSecretStoreMaxLimit {
		return nil, "", errors.New("secretstores: semantic candidate limit is invalid")
	}
	cursor, err := decodeSemanticSecretStoreCursor(rawCursor, orgID)
	if err != nil {
		return nil, "", err
	}
	where := "(org_id=$1 OR scope='platform')"
	args := []any{orgID}
	if cursor != nil {
		args = append(args, cursor.Scope, cursor.Name, cursor.ID)
		where += " AND (scope > $2 OR (scope = $2 AND name > $3) OR (scope = $2 AND name = $3 AND id > $4))"
	}
	args = append(args, limit+1)
	rows, err := q.Query(ctx, `SELECT `+storeCols+` FROM secret_stores WHERE `+where+fmt.Sprintf(" ORDER BY scope,name,id LIMIT $%d", len(args)), args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	candidates := []types.SecretStore{}
	for rows.Next() {
		store, err := scanStore(rows)
		if err != nil {
			return nil, "", err
		}
		candidates = append(candidates, *store)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(candidates) > limit {
		candidates = candidates[:limit]
		last := candidates[len(candidates)-1]
		raw, err := json.Marshal(semanticSecretStoreCursor{Version: 1, OrgID: orgID, Scope: last.Scope, Name: last.Name, ID: last.ID})
		if err != nil {
			return nil, "", err
		}
		next = base64.RawURLEncoding.EncodeToString(raw)
	}
	return candidates, next, nil
}
