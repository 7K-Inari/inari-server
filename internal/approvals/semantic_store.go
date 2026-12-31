package approvals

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

var errSemanticApprovalCursor = errors.New("approvals: invalid semantic cursor")

type semanticApprovalCursor struct {
	Version   int       `json:"v"`
	OrgID     string    `json:"orgId"`
	State     string    `json:"state"`
	Requester string    `json:"requester"`
	CreatedAt time.Time `json:"createdAt"`
	ID        string    `json:"id"`
}

func decodeSemanticApprovalCursor(raw, orgID, state, requester string) (*semanticApprovalCursor, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 2048 {
		return nil, errSemanticApprovalCursor
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, errSemanticApprovalCursor
	}
	var cursor semanticApprovalCursor
	if json.Unmarshal(decoded, &cursor) != nil || cursor.Version != 1 || cursor.OrgID != orgID || cursor.State != state || cursor.Requester != requester || cursor.CreatedAt.IsZero() || cursor.ID == "" {
		return nil, errSemanticApprovalCursor
	}
	return &cursor, nil
}

func (s *Store) listSemanticCandidates(ctx context.Context, q db.Querier, orgID, state, requester string, limit int, rawCursor string) ([]types.ApprovalRequest, string, error) {
	if limit <= 0 || limit > semanticApprovalMaxLimit {
		return nil, "", errors.New("approvals: semantic candidate limit is invalid")
	}
	cursor, err := decodeSemanticApprovalCursor(rawCursor, orgID, state, requester)
	if err != nil {
		return nil, "", err
	}
	where := "org_id=$1"
	args := []any{orgID}
	if state != "" {
		args = append(args, state)
		where += fmt.Sprintf(" AND state=$%d", len(args))
	}
	if requester != "" {
		args = append(args, requester)
		where += fmt.Sprintf(" AND requester=$%d", len(args))
	}
	if cursor != nil {
		args = append(args, cursor.CreatedAt, cursor.ID)
		where += fmt.Sprintf(" AND (created_at < $%d OR (created_at = $%d AND id < $%d))", len(args)-1, len(args)-1, len(args))
	}
	args = append(args, limit+1)
	rows, err := q.Query(ctx, `SELECT `+approvalCols+` FROM approval_requests WHERE `+where+fmt.Sprintf(" ORDER BY created_at DESC,id DESC LIMIT $%d", len(args)), args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	candidates := []types.ApprovalRequest{}
	for rows.Next() {
		request, err := scanApproval(rows)
		if err != nil {
			return nil, "", err
		}
		candidates = append(candidates, *request)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(candidates) > limit {
		candidates = candidates[:limit]
		last := candidates[len(candidates)-1]
		raw, err := json.Marshal(semanticApprovalCursor{Version: 1, OrgID: orgID, State: state, Requester: requester, CreatedAt: last.CreatedAt.UTC(), ID: last.ID})
		if err != nil {
			return nil, "", err
		}
		next = base64.RawURLEncoding.EncodeToString(raw)
	}
	return candidates, next, nil
}
