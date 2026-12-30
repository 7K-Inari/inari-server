package gitrepos

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/7K-Inari/inari-server/internal/types"
)

var errSemanticGitRepoCursor = errors.New("gitrepos: invalid semantic cursor")

type semanticGitRepoCursor struct {
	Version   int       `json:"v"`
	Filter    string    `json:"filter"`
	CreatedAt time.Time `json:"createdAt"`
	ID        string    `json:"id"`
}

func semanticGitRepoFilterHash(orgID string, teamIDs []string, privileged bool) string {
	teams := append([]string(nil), teamIDs...)
	sort.Strings(teams)
	raw, _ := json.Marshal(struct {
		OrgID      string   `json:"orgId"`
		Teams      []string `json:"teams"`
		Privileged bool     `json:"privileged"`
	}{orgID, teams, privileged})
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func (h *SemanticHandler) listSemanticRepos(ctx context.Context, orgID string, teamIDs []string, privileged bool, limit int, rawCursor string) ([]*types.TenantGitRepo, string, error) {
	if limit <= 0 || limit > semanticGitRepoMaxLimit {
		return nil, "", errors.New("gitrepos: semantic candidate limit is invalid")
	}
	filterHash := semanticGitRepoFilterHash(orgID, teamIDs, privileged)
	var cursor *semanticGitRepoCursor
	if rawCursor != "" {
		if len(rawCursor) > 2048 {
			return nil, "", errSemanticGitRepoCursor
		}
		decoded, err := base64.RawURLEncoding.DecodeString(rawCursor)
		if err != nil {
			return nil, "", errSemanticGitRepoCursor
		}
		var value semanticGitRepoCursor
		if json.Unmarshal(decoded, &value) != nil || value.Version != 1 || value.Filter != filterHash || value.CreatedAt.IsZero() || value.ID == "" {
			return nil, "", errSemanticGitRepoCursor
		}
		cursor = &value
	}
	where := "org_id=$1"
	args := []any{orgID}
	if !privileged {
		args = append(args, teamIDs)
		where += fmt.Sprintf(" AND (scope='platform' OR team_id=ANY($%d::uuid[]))", len(args))
	}
	if cursor != nil {
		args = append(args, cursor.CreatedAt, cursor.ID)
		where += fmt.Sprintf(" AND (created_at > $%d OR (created_at = $%d AND id > $%d))", len(args)-1, len(args)-1, len(args))
	}
	args = append(args, limit+1)
	rows, err := h.svc.db.Pool.Query(ctx, `SELECT id,created_at FROM tenant_git_repos WHERE `+where+fmt.Sprintf(" ORDER BY created_at,id LIMIT $%d", len(args)), args...)
	if err != nil {
		return nil, "", err
	}
	type candidate struct {
		id        string
		createdAt time.Time
	}
	candidates := []candidate{}
	for rows.Next() {
		var item candidate
		if err := rows.Scan(&item.id, &item.createdAt); err != nil {
			rows.Close()
			return nil, "", err
		}
		candidates = append(candidates, item)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(candidates) > limit {
		candidates = candidates[:limit]
		last := candidates[len(candidates)-1]
		raw, err := json.Marshal(semanticGitRepoCursor{Version: 1, Filter: filterHash, CreatedAt: last.createdAt.UTC(), ID: last.id})
		if err != nil {
			return nil, "", err
		}
		next = base64.RawURLEncoding.EncodeToString(raw)
	}
	repos := make([]*types.TenantGitRepo, 0, len(candidates))
	for _, candidate := range candidates {
		repo, err := h.svc.Get(ctx, orgID, candidate.id)
		if err != nil {
			return nil, "", err
		}
		repos = append(repos, repo)
	}
	return repos, next, nil
}
