package agentfleet

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/clusterregistry"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/inventory"
)

// SeedFixture uses production stores inside one transaction. Bulk identity
// provisioning is setup-only and is never represented as registration load.
func SeedFixture(ctx context.Context, database *db.DB, fixture *FleetFixture) error {
	if fixture == nil || len(fixture.Clusters) == 0 || len(fixture.Instances) == 0 {
		return errors.New("agentfleet: empty fixture")
	}
	var orgExists bool
	if err := database.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organizations WHERE id = $1)`, fixture.Clusters[0].OrgID).Scan(&orgExists); err != nil {
		return fmt.Errorf("agentfleet: check fixture organization: %w", err)
	}
	if !orgExists {
		return errors.New("agentfleet: fixture organization is missing")
	}
	registry := clusterregistry.NewStore()
	instances := inventory.NewStore()
	return database.WithTx(ctx, func(tx pgx.Tx) error {
		for _, cluster := range fixture.Clusters {
			if err := registry.CreateCluster(ctx, tx, &cluster); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE clusters SET keycloak_client_id = $2 WHERE id = $1`, cluster.ID, cluster.KeycloakClientID); err != nil {
				return err
			}
		}
		for _, instance := range fixture.Instances {
			if err := instances.Create(ctx, tx, &instance); err != nil {
				return err
			}
			// The production Create store leaves the additive UID default to the
			// database. Pin our deterministic expected UID immediately after it.
			if _, err := tx.Exec(ctx, `UPDATE resource_instances SET uid = $2 WHERE id = $1`, instance.ID, instance.UID); err != nil {
				return err
			}
		}
		extension := fixture.Extension
		_, err := tx.Exec(ctx, `INSERT INTO extensions (id, org_id, name, version, kind, manifest, state, client_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, extension.ID, extension.OrgID, extension.Name, extension.Version,
			extension.Kind, extension.Manifest, extension.State, extension.ClientID)
		return err
	})
}

func AssertFixture(ctx context.Context, database *db.DB, fixture *FleetFixture) error {
	if fixture == nil {
		return errors.New("agentfleet: nil fixture assertion")
	}
	clusterIDs := make([]string, 0, len(fixture.Clusters))
	instanceIDs := make([]string, 0, len(fixture.Instances))
	for _, cluster := range fixture.Clusters {
		clusterIDs = append(clusterIDs, cluster.ID)
	}
	for _, instance := range fixture.Instances {
		instanceIDs = append(instanceIDs, instance.ID)
	}
	var clusterCount, instanceCount, extensionCount int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM clusters WHERE id = ANY($1::text[])`, clusterIDs).Scan(&clusterCount); err != nil {
		return err
	}
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM resource_instances WHERE id = ANY($1::text[])`, instanceIDs).Scan(&instanceCount); err != nil {
		return err
	}
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM extensions WHERE id = $1 AND state = 'ready'`, fixture.Extension.ID).Scan(&extensionCount); err != nil {
		return err
	}
	if clusterCount != len(clusterIDs) || instanceCount != len(instanceIDs) || extensionCount != 1 {
		return fmt.Errorf("agentfleet: fixture mismatch clusters=%d/%d instances=%d/%d extension=%d/1", clusterCount, len(clusterIDs), instanceCount, len(instanceIDs), extensionCount)
	}
	rows, err := database.Pool.Query(ctx, `SELECT cluster_id, count(*) FROM resource_instances WHERE cluster_id = ANY($1::text[]) GROUP BY cluster_id`, clusterIDs)
	if err != nil {
		return err
	}
	defer rows.Close()
	perCluster := map[string]int{}
	for rows.Next() {
		var clusterID string
		var count int
		if err := rows.Scan(&clusterID, &count); err != nil {
			return err
		}
		perCluster[clusterID] = count
	}
	for _, clusterID := range clusterIDs {
		if perCluster[clusterID] != liveInstancesPerAgent {
			return fmt.Errorf("agentfleet: cluster %s has %d instances, want %d", clusterID, perCluster[clusterID], liveInstancesPerAgent)
		}
	}
	return rows.Err()
}

// DeleteFixture is intentionally limited to exact generated IDs. Audit deletion
// uses the same transaction-local escape hatch as tenant deletion and is only
// permitted here for disposable-E2E run cleanup.
func DeleteFixture(ctx context.Context, database *db.DB, fixture *FleetFixture) error {
	if fixture == nil {
		return nil
	}
	clusterIDs := make([]string, 0, len(fixture.Clusters))
	instanceIDs := make([]string, 0, len(fixture.Instances))
	for _, cluster := range fixture.Clusters {
		clusterIDs = append(clusterIDs, cluster.ID)
	}
	for _, instance := range fixture.Instances {
		instanceIDs = append(instanceIDs, instance.ID)
	}
	return database.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL audit.allow_delete = 'on'`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM cluster_addons WHERE cluster_id = ANY($1::text[])`, clusterIDs); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM outbox WHERE payload->>'clusterId' = ANY($1::text[]) OR payload->>'instanceId' = ANY($2::text[]) OR payload->>'extensionId' = $3`, clusterIDs, instanceIDs, fixture.Extension.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM audit_events WHERE object_id = ANY($1::text[]) OR object_id = ANY($2::text[]) OR object_id = $3`, clusterIDs, instanceIDs, fixture.Extension.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM extensions WHERE id = $1`, fixture.Extension.ID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM clusters WHERE id = ANY($1::text[])`, clusterIDs)
		return err
	})
}
