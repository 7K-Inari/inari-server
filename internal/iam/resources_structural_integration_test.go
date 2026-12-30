//go:build integration

package iam

import (
	"context"
	"testing"

	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

func TestSQLResourceResolverStructuralKindsAndProjectionParity(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES
		('org:acme','acme','Acme','kc-acme'),('org:other','other','Other','kc-other')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO clusters(id,org_id,name,state,capability_checksum) VALUES
		('cluster-a','org:acme','a','active','one'),('cluster-b','org:other','b','active','one')`); err != nil {
		t.Fatal(err)
	}
	statements := []string{
		`INSERT INTO cloud_accounts(id,org_id,account_id,role_arn) VALUES
			('cloudaccount:account-a','org:acme','123456789012','arn:aws:iam::123456789012:role/a'),
			('cloudaccount:account-b','org:other','123456789013','arn:aws:iam::123456789013:role/b')`,
		`INSERT INTO policy_packs(id,org_id,name,engine,version) VALUES
			('policypack:pack-a','org:acme','pack-a','kyverno','v1'),
			('policypack:global',NULL,'global','kyverno','v1')`,
		`INSERT INTO cluster_sets(id,org_id,name) VALUES('clusterset:set-a','org:acme','set-a')`,
		`INSERT INTO tenant_zones(id,slug,display_name,owner_org_id,org_id,ou_id,region,state,management_account_id) VALUES
			('zone:zone-a','zone-a','Zone A','org:acme','org:other','ou-a','us-east-1','requested','cloudaccount:account-a')`,
		`INSERT INTO extensions(id,org_id,name,version) VALUES('extension:ext-a','org:acme','ext-a','v1')`,
		`INSERT INTO rollouts(id,org_id,name,kind) VALUES('rollout:rollout-a','org:acme','rollout-a','capability')`,
		`INSERT INTO drift_events(id,org_id,cluster_id,kind) VALUES('drift:drift-a','org:acme','cluster-a','instance_spec')`,
		`INSERT INTO approval_requests(id,org_id,version,spec,requester) VALUES
			('11111111-1111-4111-8111-111111111111','org:acme','','{}','user:a')`,
		`INSERT INTO notification_endpoints(id,org_id,name,kind,url) VALUES('nep:endpoint-a','org:acme','endpoint-a','webhook','https://example.invalid')`,
		`INSERT INTO secret_stores(id,org_id,name,scope,targets,provider) VALUES
			('secretstore:store-a','org:acme','store-a','cluster','{"clusterIds":["cluster-a"]}','{"vault":{"server":"https://vault.example.invalid","path":"secret","authSecretRef":{"name":"vault","namespace":"inari"}}}')`,
		`INSERT INTO audit_events(org_id,actor,action,object_type,object_id,payload) VALUES
			('org:acme','user:a','test.action','test','one','{}')`,
	}
	for _, statement := range statements {
		if _, err := database.Pool.Exec(ctx, statement); err != nil {
			t.Fatalf("fixture statement failed: %v\n%s", err, statement)
		}
	}
	resolver, err := NewSQLResourceResolver(database.Pool, DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		kind, id, action string
	}{
		{kind: "cloud_account", id: "account-a", action: "cloud_accounts.read"},
		{kind: "policy_pack", id: "pack-a", action: "policies.packs.read"},
		{kind: "cluster_set", id: "set-a", action: "fleet.cluster_sets.read"},
		{kind: "tenant_zone", id: "zone-a", action: "zones.zones.read"},
		{kind: "extension", id: "ext-a", action: "extensions.extensions.read"},
		{kind: "rollout", id: "rollout-a", action: "fleet.rollouts.read"},
		{kind: "drift_event", id: "drift-a", action: "fleet.drift.read"},
		{kind: "approval_request", id: "11111111-1111-4111-8111-111111111111", action: "approvals.requests.read"},
		{kind: "notification_endpoint", id: "endpoint-a", action: "notifications.endpoints.read"},
		{kind: "secret_store", id: "store-a", action: "secret_stores.read"},
	} {
		t.Run(test.kind, func(t *testing.T) {
			irn, err := NewIRN("org:acme", test.kind, test.id)
			if err != nil {
				t.Fatal(err)
			}
			resolved, err := resolver.ResolveIdentitySelection(ctx, "org:acme", Statement{Sid: "Read", Effect: EffectAllow, Actions: []string{test.action}, Resources: []string{irn.String()}})
			if err != nil {
				t.Fatal(err)
			}
			if len(resolved.Attestations) != 1 || resolved.Attestations[0].Resource.ResourceID != test.id || resolved.Attestations[0].Parent == nil || resolved.Attestations[0].Parent.Kind != "organization" {
				t.Fatalf("structural attestation = %+v, want one exact org-parent resource", resolved.Attestations)
			}
		})
	}
	for _, test := range []struct {
		kind, id, action string
	}{
		{kind: "cloud_account", id: "account-b", action: "cloud_accounts.read"},
		{kind: "policy_pack", id: "global", action: "policies.packs.read"},
	} {
		irn, err := NewIRN("org:acme", test.kind, test.id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := resolver.ResolveIdentitySelection(ctx, "org:acme", Statement{Sid: "Read", Effect: EffectAllow, Actions: []string{test.action}, Resources: []string{irn.String()}}); err == nil {
			t.Errorf("cross-org/platform-global %s %s resolved as an exact tenant resource", test.kind, test.id)
		}
	}
	parents, err := resolver.LoadStructuralParents(ctx, "org:acme")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]ResourceAttestation{}
	for _, attestation := range parents {
		if attestation.Resource.ResourceType == "audit_event" {
			t.Fatal("audit event entered bulk structural projection")
		}
		seen[attestation.Resource.ResourceType+"/"+attestation.Resource.ResourceID] = attestation
	}
	for _, test := range []struct{ kind, id string }{
		{kind: "cloud_account", id: "account-a"}, {kind: "policy_pack", id: "pack-a"},
		{kind: "cluster_set", id: "set-a"}, {kind: "tenant_zone", id: "zone-a"},
		{kind: "extension", id: "ext-a"}, {kind: "rollout", id: "rollout-a"},
		{kind: "drift_event", id: "drift-a"}, {kind: "approval_request", id: "11111111-1111-4111-8111-111111111111"},
		{kind: "notification_endpoint", id: "endpoint-a"}, {kind: "secret_store", id: "store-a"},
	} {
		attestation, ok := seen[test.kind+"/"+test.id]
		if !ok || attestation.Parent == nil || attestation.Parent.Kind != "organization" || attestation.Parent.ID != "acme" {
			t.Errorf("missing/mis-scoped structural parent for %s/%s: %+v", test.kind, test.id, attestation)
		}
	}
	if _, ok := seen["policy_pack/global"]; ok {
		t.Fatal("platform-global policy pack entered tenant structural projection")
	}
}
