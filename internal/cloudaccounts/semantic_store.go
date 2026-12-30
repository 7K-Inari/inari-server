package cloudaccounts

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

var errSemanticAccountCursor = errors.New("cloudaccounts: invalid semantic cursor")

type semanticAccountCursor struct {
	Version   int       `json:"v"`
	OrgID     string    `json:"orgId"`
	CreatedAt time.Time `json:"createdAt"`
	ID        string    `json:"id"`
}

func encodeSemanticAccountCursor(cursor semanticAccountCursor) (string, error) {
	raw, err := json.Marshal(cursor)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func decodeSemanticAccountCursor(raw, orgID string) (*semanticAccountCursor, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 2048 {
		return nil, errSemanticAccountCursor
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, errSemanticAccountCursor
	}
	var cursor semanticAccountCursor
	if json.Unmarshal(decoded, &cursor) != nil || cursor.Version != 1 || cursor.OrgID != orgID || cursor.CreatedAt.IsZero() || cursor.ID == "" {
		return nil, errSemanticAccountCursor
	}
	return &cursor, nil
}

func (s *Store) ListSemanticCandidates(ctx context.Context, q db.Querier, orgID string, limit int, rawCursor string) ([]types.CloudAccount, string, error) {
	if limit <= 0 || limit > semanticAccountMaxLimit {
		return nil, "", fmt.Errorf("cloudaccounts: semantic candidate limit %d is invalid", limit)
	}
	cursor, err := decodeSemanticAccountCursor(rawCursor, orgID)
	if err != nil {
		return nil, "", err
	}
	where := "org_id=$1"
	args := []any{orgID}
	if cursor != nil {
		args = append(args, cursor.CreatedAt, cursor.ID)
		where += fmt.Sprintf(" AND (created_at > $2 OR (created_at = $2 AND id > $3))")
	}
	args = append(args, limit+1)
	query := `SELECT ` + accountCols + ` FROM cloud_accounts WHERE ` + where + fmt.Sprintf(" ORDER BY created_at,id LIMIT $%d", len(args))
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	candidates := []types.CloudAccount{}
	for rows.Next() {
		account, err := scanAccount(rows)
		if err != nil {
			return nil, "", err
		}
		candidates = append(candidates, *account)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(candidates) > limit {
		candidates = candidates[:limit]
		last := candidates[len(candidates)-1]
		next, err = encodeSemanticAccountCursor(semanticAccountCursor{Version: 1, OrgID: orgID, CreatedAt: last.CreatedAt.UTC(), ID: last.ID})
		if err != nil {
			return nil, "", err
		}
	}
	return candidates, next, nil
}
