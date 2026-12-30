package verification

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
)

var errSemanticVerificationCursor = errors.New("verification: invalid semantic cursor")

type semanticVerificationCursor struct {
	Version    int       `json:"v"`
	OrgID      string    `json:"orgId"`
	InstanceID string    `json:"instanceId,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
	ID         string    `json:"id"`
}

func decodeSemanticVerificationCursor(raw, orgID, instanceID string) (*semanticVerificationCursor, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 2048 {
		return nil, errSemanticVerificationCursor
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, errSemanticVerificationCursor
	}
	var cursor semanticVerificationCursor
	if json.Unmarshal(decoded, &cursor) != nil || cursor.Version != 1 || cursor.OrgID != orgID || cursor.InstanceID != instanceID || cursor.CreatedAt.IsZero() || cursor.ID == "" {
		return nil, errSemanticVerificationCursor
	}
	return &cursor, nil
}

func encodeSemanticVerificationCursor(orgID, instanceID string, createdAt time.Time, id string) (string, error) {
	raw, err := json.Marshal(semanticVerificationCursor{Version: 1, OrgID: orgID, InstanceID: instanceID, CreatedAt: createdAt.UTC(), ID: id})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (s *Store) ListSemanticSuites(ctx context.Context, q db.Querier, orgID string, limit int, rawCursor string) ([]SuiteRelease, string, error) {
	if limit <= 0 || limit > 100 {
		return nil, "", errors.New("verification: semantic suite limit is invalid")
	}
	cursor, err := decodeSemanticVerificationCursor(rawCursor, orgID, "")
	if err != nil {
		return nil, "", err
	}
	where := "org_id=$1"
	args := []any{orgID}
	if cursor != nil {
		args = append(args, cursor.CreatedAt, cursor.ID)
		where += " AND (created_at < $2 OR (created_at = $2 AND id < $3))"
	}
	args = append(args, limit+1)
	rows, err := q.Query(ctx, `SELECT `+suiteReleaseCols+` FROM verification_suite_releases WHERE `+where+fmt.Sprintf(" ORDER BY created_at DESC,id DESC LIMIT $%d", len(args)), args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	candidates := []SuiteRelease{}
	for rows.Next() {
		release, err := scanSuiteRelease(rows)
		if err != nil {
			return nil, "", err
		}
		candidates = append(candidates, *release)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(candidates) > limit {
		candidates = candidates[:limit]
		last := candidates[len(candidates)-1]
		next, err = encodeSemanticVerificationCursor(orgID, "", last.AdmittedAt, last.ID)
		if err != nil {
			return nil, "", err
		}
	}
	return candidates, next, nil
}

func (s *Store) ListSemanticRuns(ctx context.Context, q db.Querier, orgID, instanceID string, limit int, rawCursor string) ([]Run, string, error) {
	if limit <= 0 || limit > 200 {
		return nil, "", errors.New("verification: semantic run limit is invalid")
	}
	cursor, err := decodeSemanticVerificationCursor(rawCursor, orgID, instanceID)
	if err != nil {
		return nil, "", err
	}
	where := "org_id=$1 AND instance_id=$2"
	args := []any{orgID, instanceID}
	if cursor != nil {
		args = append(args, cursor.CreatedAt, cursor.ID)
		where += " AND (created_at < $3 OR (created_at = $3 AND id < $4))"
	}
	args = append(args, limit+1)
	rows, err := q.Query(ctx, `SELECT `+runCols+` FROM verification_runs WHERE `+where+fmt.Sprintf(" ORDER BY created_at DESC,id DESC LIMIT $%d", len(args)), args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	candidates := []Run{}
	for rows.Next() {
		run, err := scanRun(rows)
		if err != nil {
			return nil, "", err
		}
		candidates = append(candidates, *run)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(candidates) > limit {
		candidates = candidates[:limit]
		last := candidates[len(candidates)-1]
		next, err = encodeSemanticVerificationCursor(orgID, instanceID, last.CreatedAt, last.ID)
		if err != nil {
			return nil, "", err
		}
	}
	return candidates, next, nil
}
