//go:build integration

package authz

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/openfga/go-sdk/client"
)

func integrationModelEndpoint(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	return endpoint
}

func authorizationModelCount(t *testing.T, store *OpenFGAStore) int {
	t.Helper()
	count := 0
	var token *string
	for {
		opts := client.ClientReadAuthorizationModelsOptions{}
		if token != nil {
			opts.ContinuationToken = token
		}
		response, err := store.client.ReadAuthorizationModels(context.Background()).Options(opts).Execute()
		if err != nil {
			t.Fatal(err)
		}
		count += len(response.AuthorizationModels)
		if response.ContinuationToken == nil || *response.ContinuationToken == "" {
			return count
		}
		token = response.ContinuationToken
	}
}

func TestOpenFGAStoreReusesExactModel(t *testing.T) {
	endpoint := integrationModelEndpoint(t)
	name := fmt.Sprintf("model-reuse-%d", time.Now().UnixNano())
	first, err := NewOpenFGAStore(context.Background(), endpoint, name)
	if err != nil {
		t.Fatal(err)
	}
	if first.AuthorizationModelID() == "" || first.AuthorizationModelVersion() != ModelV1Version {
		t.Fatalf("model identity = %q / %q", first.AuthorizationModelID(), first.AuthorizationModelVersion())
	}
	before := authorizationModelCount(t, first)
	second, err := NewOpenFGAStore(context.Background(), endpoint, name)
	if err != nil {
		t.Fatal(err)
	}
	if second.AuthorizationModelID() != first.AuthorizationModelID() {
		t.Fatalf("model IDs differ: %q != %q", second.AuthorizationModelID(), first.AuthorizationModelID())
	}
	if after := authorizationModelCount(t, second); after != before {
		t.Fatalf("routine startup wrote a model: before=%d after=%d", before, after)
	}
	if err := second.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if after := authorizationModelCount(t, second); after != before {
		t.Fatalf("readiness wrote a model: before=%d after=%d", before, after)
	}
}

func TestOpenFGAStoreRejectsModelDrift(t *testing.T) {
	endpoint := integrationModelEndpoint(t)
	store, err := NewOpenFGAStore(context.Background(), endpoint, fmt.Sprintf("model-drift-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	changed := ModelV1()
	changed.TypeDefinitions = changed.TypeDefinitions[:len(changed.TypeDefinitions)-1]
	response, err := store.client.WriteAuthorizationModel(context.Background()).Body(changed).Execute()
	if err != nil {
		t.Fatal(err)
	}
	store.modelID = response.AuthorizationModelId
	if err := store.client.SetAuthorizationModelId(response.AuthorizationModelId); err != nil {
		t.Fatal(err)
	}
	if err := store.Ping(context.Background()); err == nil {
		t.Fatal("Ping must reject an incompatible selected model")
	}
}
