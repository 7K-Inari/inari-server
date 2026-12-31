package clusterregistry

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/iam"
)

type clusterGrantProposalWriter interface {
	ProposeClusterRegistrationDefaults(ctx context.Context, tx pgx.Tx, orgID, clusterID, actor string) error
}

// ClusterAccessApplication is the IAM-owned native grant contract used by the
// semantic cluster adapter. No grant lifecycle/storage is implemented here.
type ClusterAccessApplication interface {
	clusterGrantProposalWriter
	ListClusterAccessGrants(ctx context.Context, orgID, clusterID string) ([]iam.ClusterAccessGrant, error)
	AdjustClusterAccessGrant(ctx context.Context, orgID, id string, profile iam.ClusterAccessProfile, expectedRevision int64, actor string) (iam.ClusterAccessGrant, error)
	ConfirmClusterAccessGrant(ctx context.Context, orgID, id string, expectedRevision int64, actor string) (iam.ClusterAccessGrant, error)
	DeactivateClusterAccessGrant(ctx context.Context, orgID, id string, expectedRevision int64, actor string) (iam.ClusterAccessGrant, error)
}
