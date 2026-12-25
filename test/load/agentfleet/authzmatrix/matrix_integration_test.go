//go:build integration

package authzmatrix

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/testutil"
)

func TestPermissionMatrixOpenFGAIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	store, err := authz.NewOpenFGAStore(ctx, endpoint, fmt.Sprintf("permission-matrix-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	input := validMatrixInput()
	if err := store.WriteTuples(ctx, input.Desired); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteTuples(ctx, []authz.Tuple{{User: "user:root", Relation: authz.RelationSuperuser, Object: authz.ObjectPlatform}}); err != nil {
		t.Fatal(err)
	}
	matrix, err := Build(input)
	if err != nil {
		t.Fatal(err)
	}
	report, err := Execute(ctx, store, matrix)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != "PASS" || report.GeneratedRows == 0 || report.ExecutedRows != report.GeneratedRows || report.SucceededRows != report.GeneratedRows {
		t.Fatalf("real OpenFGA permission matrix = %+v", report)
	}
}
