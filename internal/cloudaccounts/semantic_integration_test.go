//go:build integration

package cloudaccounts

import (
	"context"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

type semanticAccountAuthorizer struct{ allowedID string }

func (a *semanticAccountAuthorizer) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	if request.Resource.Kind == "cluster" {
		return request.Resource.ID == "cluster-a", nil
	}
	return request.Resource.ID == a.allowedID, nil
}
func (a *semanticAccountAuthorizer) BatchCheck(_ context.Context, request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	out := make([]authz.BatchCheckDecision, len(request.Candidates))
	for i, candidate := range request.Candidates {
		out[i] = authz.BatchCheckDecision{Resource: candidate, Allowed: candidate.ID == a.allowedID}
	}
	return out, nil
}

func TestSemanticCloudAccountsExactAndCandidatePages(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES('org:acme','acme','Acme','kc-acme'),('org:other','other','Other','kc-other');
		INSERT INTO clusters(id,org_id,name,state) VALUES('cluster-a','org:acme','a','active'),('cluster-b','org:other','b','active');
		INSERT INTO cloud_accounts(id,org_id,account_id,role_arn,created_at) VALUES
		('cloudaccount:a','org:acme','123456789012','arn:aws:iam::123456789012:role/a','2024-01-02T00:00:00Z'),
		('cloudaccount:b','org:acme','123456789013','arn:aws:iam::123456789013:role/b','2024-01-01T00:00:00Z'),
		('cloudaccount:c','org:other','123456789014','arn:aws:iam::123456789014:role/c','2024-01-03T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	semantic, err := NewSemanticService(NewService(database, NewStore(), nil, nil), &semanticAccountAuthorizer{allowedID: "b"})
	if err != nil {
		t.Fatal(err)
	}
	subject := authz.Subject{OrgID: "org:acme", UserID: "user-1"}
	if _, err := semantic.CheckAccount(ctx, subject, "org:acme", "cloudaccount:a", "cloud_accounts.read"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("denied read = %v, want not found", err)
	}
	account, err := semantic.CheckAccount(ctx, subject, "org:acme", "cloudaccount:b", "cloud_accounts.manage")
	if err != nil || account.ID != "cloudaccount:b" {
		t.Fatalf("allowed manage = %+v, %v", account, err)
	}
	first, err := semantic.List(ctx, subject, "org:acme", SemanticListOptions{Limit: 1})
	if err != nil || len(first.Accounts) != 1 || first.Accounts[0].ID != "cloudaccount:b" || first.NextCursor == "" {
		t.Fatalf("allowed first page = %+v, %v", first, err)
	}
	second, err := semantic.List(ctx, subject, "org:acme", SemanticListOptions{Limit: 1, Cursor: first.NextCursor})
	if err != nil || len(second.Accounts) != 0 || second.NextCursor != "" {
		t.Fatalf("denied second page = %+v, %v", second, err)
	}
	if err := semantic.CheckCluster(ctx, subject, "org:acme", "cluster-a"); err != nil {
		t.Fatalf("same-org cluster check: %v", err)
	}
	if err := semantic.CheckCluster(ctx, subject, "org:acme", "cluster-b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-org cluster check = %v, want not found", err)
	}
}
