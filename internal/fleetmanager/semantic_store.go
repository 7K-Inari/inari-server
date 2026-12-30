package fleetmanager

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

var errSemanticFleetCursor = errors.New("fleetmanager: invalid semantic cursor")

type semanticFleetCursor struct {
	Version   int    `json:"v"`
	Kind      string `json:"kind"`
	OrgID     string `json:"orgId"`
	ClusterID string `json:"clusterId"`
	Status    string `json:"status"`
	RolloutID string `json:"rolloutId"`
	Stage     int    `json:"stage"`
	ID        string `json:"id"`
}

func (s *Store) listSemanticCandidates(ctx context.Context, q db.Querier, orgID string, options SemanticListOptions) ([]any, string, error) {
	if options.Limit <= 0 || options.Limit > semanticFleetMaxLimit {
		return nil, "", errors.New("fleetmanager: semantic candidate limit is invalid")
	}
	after := ""
	if options.Cursor != "" {
		if len(options.Cursor) > 2048 {
			return nil, "", errSemanticFleetCursor
		}
		decoded, err := base64.RawURLEncoding.DecodeString(options.Cursor)
		if err != nil {
			return nil, "", errSemanticFleetCursor
		}
		var cursor semanticFleetCursor
		if json.Unmarshal(decoded, &cursor) != nil || cursor.Version != 1 || cursor.Kind != options.Kind || cursor.OrgID != orgID ||
			cursor.ClusterID != options.ClusterID || cursor.Status != options.Status || cursor.RolloutID != options.RolloutID || cursor.Stage != options.Stage || cursor.ID == "" {
			return nil, "", errSemanticFleetCursor
		}
		after = cursor.ID
	}
	var columns, table, idColumn string
	where := []string{}
	args := []any{}
	switch options.Kind {
	case "cluster_set":
		columns, table, idColumn = clusterSetCols, "cluster_sets", "id"
		where = append(where, "org_id=$1")
		args = append(args, orgID)
	case "rollout":
		columns, table, idColumn = rolloutCols, "rollouts", "id"
		where = append(where, "org_id=$1")
		args = append(args, orgID)
	case "agent_channel":
		columns, table, idColumn = channelCols, "agent_channels", "id"
		where = append(where, "org_id=$1")
		args = append(args, orgID)
	case "drift_event":
		columns, table, idColumn = driftCols, "drift_events", "id"
		where = append(where, "org_id=$1")
		args = append(args, orgID)
		if options.ClusterID != "" {
			args = append(args, options.ClusterID)
			where = append(where, fmt.Sprintf("cluster_id=$%d", len(args)))
		}
		if options.Status != "" {
			args = append(args, options.Status)
			where = append(where, fmt.Sprintf("status=$%d", len(args)))
		}
	case "cluster":
		columns, table, idColumn = "id", "clusters", "id"
		where = append(where, "org_id=$1", "state IN ('active','degraded','cordoned')")
		args = append(args, orgID)
	case "rollout_target":
		columns, table, idColumn = "rollout_id,cluster_id,stage,status,COALESCE(command_id,''),observed_health,updated_at", "rollout_targets", "cluster_id"
		where = append(where, "rollout_id=$1", "stage=$2")
		args = append(args, options.RolloutID, options.Stage)
	default:
		return nil, "", errors.New("fleetmanager: unknown semantic candidate kind")
	}
	if after != "" {
		args = append(args, after)
		where = append(where, fmt.Sprintf("%s > $%d", idColumn, len(args)))
	}
	args = append(args, options.Limit+1)
	rows, err := q.Query(ctx, `SELECT `+columns+` FROM `+table+` WHERE `+strings.Join(where, " AND ")+fmt.Sprintf(" ORDER BY %s LIMIT $%d", idColumn, len(args)), args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	candidates := []any{}
	ids := []string{}
	for rows.Next() {
		switch options.Kind {
		case "cluster_set":
			value, err := scanClusterSet(rows)
			if err != nil {
				return nil, "", err
			}
			candidates = append(candidates, *value)
			ids = append(ids, value.ID)
		case "rollout":
			value, err := scanRollout(rows)
			if err != nil {
				return nil, "", err
			}
			candidates = append(candidates, *value)
			ids = append(ids, value.ID)
		case "agent_channel":
			value, err := scanChannel(rows)
			if err != nil {
				return nil, "", err
			}
			candidates = append(candidates, *value)
			ids = append(ids, value.ID)
		case "drift_event":
			value, err := scanDriftEvent(rows)
			if err != nil {
				return nil, "", err
			}
			candidates = append(candidates, *value)
			ids = append(ids, value.ID)
		case "cluster":
			var id string
			if err := rows.Scan(&id); err != nil {
				return nil, "", err
			}
			candidates = append(candidates, types.Cluster{ID: id, OrgID: orgID})
			ids = append(ids, id)
		case "rollout_target":
			var value types.RolloutTarget
			if err := rows.Scan(&value.RolloutID, &value.ClusterID, &value.Stage, &value.Status, &value.CommandID, &value.ObservedHealth, &value.UpdatedAt); err != nil {
				return nil, "", err
			}
			candidates = append(candidates, value)
			ids = append(ids, value.ClusterID)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(candidates) > options.Limit {
		candidates = candidates[:options.Limit]
		raw, err := json.Marshal(semanticFleetCursor{Version: 1, Kind: options.Kind, OrgID: orgID, ClusterID: options.ClusterID, Status: options.Status, RolloutID: options.RolloutID, Stage: options.Stage, ID: ids[options.Limit-1]})
		if err != nil {
			return nil, "", err
		}
		next = base64.RawURLEncoding.EncodeToString(raw)
	}
	return candidates, next, nil
}
