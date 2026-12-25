package agentfleet

import (
	"context"
	"errors"
	"os"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/authzrebuild"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/tenancy"
)

func runPermissionMatrixCLI(ctx context.Context, opts LiveOptions) error {
	if err := RunPreflight(ctx, opts.Preflight, opts.Runner); err != nil {
		return err
	}
	database, err := db.Connect(ctx, opts.DSN)
	if err != nil {
		return err
	}
	defer database.Close()
	idp := tenancy.NewKeycloakAdmin(opts.Keycloak.BaseURL, opts.Keycloak.Realm, opts.Keycloak.AdminClientID, opts.Keycloak.AdminSecret)
	source := authzrebuild.NewSource(
		authzrebuild.NewPostgresSourceFromDB(database), idp, envDefault("AGENTFLEET_PLATFORM_ADMIN_GROUP", "platform-admins"),
	)
	store, err := authz.OpenExistingOpenFGAStore(ctx, opts.OpenFGA.Endpoint, opts.OpenFGA.StoreName)
	if err != nil {
		return err
	}
	report, err := RunPermissionMatrix(ctx, PermissionMatrixOptions{
		RunID: opts.RunID, Source: source, Store: store,
		FixturePath: os.Getenv("AGENTFLEET_AUTHZ_FIXTURE"), BindingPath: os.Getenv("AGENTFLEET_AUTHZ_BINDING"),
		PreDeletionEvidencePath:         os.Getenv("AGENTFLEET_AUTHZ_PRE_DELETION_EVIDENCE"),
		TrustedPreRegisteredManifestSHA: os.Getenv("AGENTFLEET_AUTHZ_TRUSTED_PRE_REGISTERED_MANIFEST_SHA256"),
		TrustedRecoveredRunManifestSHA:  os.Getenv("AGENTFLEET_AUTHZ_RECOVERED_RUN_MANIFEST_SHA256"),
		DatabaseSchemaVersion:           envDefault("AGENTFLEET_AUTHZ_DATABASE_SCHEMA_VERSION", "v1"),
		ArtifactRoot:                    opts.ArtifactRoot, ExternalArtifactBase: opts.ExternalArtifactBase,
	})
	if err != nil {
		return err
	}
	if report.Status != "PASS" {
		return errors.New("agentfleet: permission matrix did not pass")
	}
	return nil
}
