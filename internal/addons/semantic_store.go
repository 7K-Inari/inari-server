package addons

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/types"
)

var errSemanticAddonCursor = errors.New("addons: invalid semantic cursor")

type semanticAddonCursor struct {
	Version int    `json:"v"`
	Filter  string `json:"filter"`
	ID      string `json:"id"`
}

func semanticAddonFilterHash(orgID, clusterID string, teamIDs []string) string {
	raw, _ := json.Marshal(struct {
		OrgID     string   `json:"orgId"`
		ClusterID string   `json:"clusterId"`
		Teams     []string `json:"teams"`
	}{orgID, clusterID, teamIDs})
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func (s *SemanticService) listSemanticCandidates(ctx context.Context, orgID, clusterID string, teamIDs []string, limit int, rawCursor string) ([]*types.ClusterAddon, string, error) {
	if limit <= 0 || limit > semanticAddonMaxLimit {
		return nil, "", errors.New("addons: semantic candidate limit is invalid")
	}
	filterHash := semanticAddonFilterHash(orgID, clusterID, teamIDs)
	after := ""
	if rawCursor != "" {
		if len(rawCursor) > 2048 {
			return nil, "", errSemanticAddonCursor
		}
		decoded, err := base64.RawURLEncoding.DecodeString(rawCursor)
		if err != nil {
			return nil, "", errSemanticAddonCursor
		}
		var cursor semanticAddonCursor
		if json.Unmarshal(decoded, &cursor) != nil || cursor.Version != 1 || cursor.Filter != filterHash || cursor.ID == "" {
			return nil, "", errSemanticAddonCursor
		}
		after = cursor.ID
	}
	where := "org_id=$1 AND cluster_id IN ($2,'*')"
	args := []any{orgID, clusterID}
	if after != "" {
		args = append(args, after)
		where += fmt.Sprintf(" AND id > $%d", len(args))
	}
	args = append(args, limit+1)
	rows, err := s.svc.db.Pool.Query(ctx, `SELECT id FROM cluster_addons WHERE `+where+fmt.Sprintf(" ORDER BY id LIMIT $%d", len(args)), args...)
	if err != nil {
		return nil, "", err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, "", err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(ids) > limit {
		ids = ids[:limit]
		raw, err := json.Marshal(semanticAddonCursor{Version: 1, Filter: filterHash, ID: ids[len(ids)-1]})
		if err != nil {
			return nil, "", err
		}
		next = base64.RawURLEncoding.EncodeToString(raw)
	}
	candidates := make([]*types.ClusterAddon, 0, len(ids))
	for _, id := range ids {
		addon, err := s.svc.Get(ctx, orgID, id)
		if err != nil {
			return nil, "", err
		}
		candidates = append(candidates, addon)
	}
	return candidates, next, nil
}
