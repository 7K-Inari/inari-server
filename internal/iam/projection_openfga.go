package iam

import (
	"context"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	openfga "github.com/openfga/go-sdk"
	"github.com/openfga/go-sdk/client"
)

// ProjectionTuplePage is one bounded continuation page from the shared store.
type ProjectionTuplePage struct {
	Tuples            []authz.Tuple
	ContinuationToken string
}

// ProjectionTupleReader pages current OpenFGA state without creating a store or model.
type ProjectionTupleReader interface {
	ReadProjectionTuplePage(ctx context.Context, continuationToken string, pageSize int) (ProjectionTuplePage, error)
}

// ProjectionOpenFGAReader is a read-only paginated shared-store adapter.
type ProjectionOpenFGAReader struct {
	client *client.OpenFgaClient
}

func NewProjectionOpenFGAReader(ctx context.Context, apiURL, storeName string) (*ProjectionOpenFGAReader, error) {
	if apiURL == "" || storeName == "" {
		return nil, fmt.Errorf("iam projection OpenFGA endpoint and store name are required")
	}
	sdk, err := client.NewSdkClient(&client.ClientConfiguration{ApiUrl: apiURL})
	if err != nil {
		return nil, fmt.Errorf("iam projection OpenFGA client: %w", err)
	}
	response, err := sdk.ListStores(ctx).Execute()
	if err != nil {
		return nil, fmt.Errorf("iam projection list OpenFGA stores: %w", err)
	}
	for _, store := range response.Stores {
		if store.Name == storeName {
			if err := sdk.SetStoreId(store.Id); err != nil {
				return nil, err
			}
			return &ProjectionOpenFGAReader{client: sdk}, nil
		}
	}
	return nil, fmt.Errorf("iam projection OpenFGA store %q not found", storeName)
}

func (r *ProjectionOpenFGAReader) ReadProjectionTuplePage(ctx context.Context, continuationToken string, pageSize int) (ProjectionTuplePage, error) {
	if r == nil || r.client == nil {
		return ProjectionTuplePage{}, fmt.Errorf("iam projection OpenFGA reader is not configured")
	}
	if pageSize <= 0 || pageSize > 100 {
		return ProjectionTuplePage{}, fmt.Errorf("%w: OpenFGA read page size must be between 1 and 100", ErrCompilerLimit)
	}
	options := client.ClientReadOptions{PageSize: openfga.PtrInt32(int32(pageSize))}
	if continuationToken != "" {
		options.ContinuationToken = &continuationToken
	}
	response, err := r.client.Read(ctx).Body(client.ClientReadRequest{}).Options(options).Execute()
	if err != nil {
		return ProjectionTuplePage{}, fmt.Errorf("iam projection read OpenFGA tuples: %w", err)
	}
	page := ProjectionTuplePage{Tuples: make([]authz.Tuple, 0, len(response.Tuples)), ContinuationToken: response.ContinuationToken}
	for _, tuple := range response.Tuples {
		page.Tuples = append(page.Tuples, authz.Tuple{User: tuple.Key.User, Relation: tuple.Key.Relation, Object: tuple.Key.Object})
	}
	return page, nil
}

// OrganizationProjectionWriter is the only mutation seam used by the projector.
type OrganizationProjectionWriter interface {
	WriteTuplesForOrganization(ctx context.Context, orgID authz.OrgID, tuples []authz.Tuple) error
	DeleteTuplesForOrganization(ctx context.Context, orgID authz.OrgID, tuples []authz.Tuple) error
}

// ScopedProjectionWriter adapts the reviewed org-scoped invalidating writer.
type ScopedProjectionWriter struct {
	store    *authz.InvalidatingStore
	database *db.DB
}

func NewScopedProjectionWriter(store *authz.InvalidatingStore, database ...*db.DB) (*ScopedProjectionWriter, error) {
	if store == nil {
		return nil, fmt.Errorf("iam projection invalidating store is required")
	}
	if len(database) > 1 {
		return nil, fmt.Errorf("iam projection accepts at most one maintenance database")
	}
	var maintenance *db.DB
	if len(database) == 1 {
		maintenance = database[0]
		if maintenance == nil || maintenance.Pool == nil {
			return nil, fmt.Errorf("iam projection maintenance database is required")
		}
	}
	return &ScopedProjectionWriter{store: store, database: maintenance}, nil
}

func (w *ScopedProjectionWriter) WriteTuplesForOrganization(ctx context.Context, orgID authz.OrgID, tuples []authz.Tuple) error {
	return w.withSharedMaintenance(ctx, func() error {
		return w.store.WriteTuplesForOrganization(ctx, orgID, tuples)
	})
}

func (w *ScopedProjectionWriter) DeleteTuplesForOrganization(ctx context.Context, orgID authz.OrgID, tuples []authz.Tuple) error {
	return w.withSharedMaintenance(ctx, func() error {
		return w.store.DeleteTuplesForOrganization(ctx, orgID, tuples)
	})
}

func (w *ScopedProjectionWriter) withSharedMaintenance(ctx context.Context, write func() error) error {
	if isGlobalMaintenanceWriter(ctx) || w.database == nil {
		return write()
	}
	release, err := acquireGlobalMaintenanceSharedSession(ctx, w.database)
	if err != nil {
		return err
	}
	defer release()
	return write()
}

var _ ProjectionTupleReader = (*ProjectionOpenFGAReader)(nil)
var _ OrganizationProjectionWriter = (*ScopedProjectionWriter)(nil)
