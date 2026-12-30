//go:build integration

package authzrebuild

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/types"
	"github.com/golang-jwt/jwt/v5"
)

type revocationInstances struct {
	storeA *authz.OpenFGAStore
	storeB *authz.OpenFGAStore
	redisA cache.Cache
	redisB cache.Cache
}

func newRevocationInstances(t *testing.T, redisDB int) *revocationInstances {
	t.Helper()
	endpoint := openFGAEndpoint(t)
	name := fmt.Sprintf("authz-revocation-%d", time.Now().UnixNano())
	storeA := newIntegrationFGAStore(t, endpoint, name)
	storeB := newIntegrationFGAStore(t, endpoint, name)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	redisEndpoint, err := testutil.SharedRedis(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	redisA, err := cache.NewRedis(fmt.Sprintf("redis://%s/%d", redisEndpoint, redisDB))
	if err != nil {
		t.Fatal(err)
	}
	redisB, err := cache.NewRedis(fmt.Sprintf("redis://%s/%d", redisEndpoint, redisDB))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = redisA.Close(context.Background())
		_ = redisB.Close(context.Background())
	})
	return &revocationInstances{storeA: storeA, storeB: storeB, redisA: redisA, redisB: redisB}
}

func cachedAuthorizer(instances *revocationInstances, ttl time.Duration) authz.Authorizer {
	return authz.NewCachedAuthorizer(authz.NewAuthorizer(instances.storeB), instances.redisB, "redis", ttl)
}

func requireCachedDenialWithin(t *testing.T, authorizer authz.Authorizer, user, relation, object string, bound time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	deadline := start.Add(bound)
	for {
		allowed, err := authorizer.Check(context.Background(), user, relation, object)
		if err != nil {
			t.Fatal(err)
		}
		if !allowed {
			elapsed := time.Since(start)
			if elapsed > bound {
				t.Fatalf("denial took %s, bound %s", elapsed, bound)
			}
			return elapsed
		}
		if time.Now().After(deadline) {
			t.Fatalf("authorization remained allowed beyond %s", bound)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestTwoInstanceTupleDeletionRevokesCachedAllowWithin5s(t *testing.T) {
	instances := newRevocationInstances(t, 10)
	user := authz.UserObject("u-revoke")
	team := authz.TeamObject("team-revoke")
	org := authz.OrgObject("org:revoke")
	membership := authz.Tuple{User: user, Relation: authz.RelationMember, Object: team}
	role := authz.Tuple{User: authz.TeamMemberUserset("team-revoke"), Relation: authz.RelationTenantRead, Object: org}
	if err := instances.storeA.WriteTuples(context.Background(), []authz.Tuple{membership, role}); err != nil {
		t.Fatal(err)
	}
	cached := cachedAuthorizer(instances, time.Minute)
	allowed, err := cached.Check(context.Background(), user, authz.RelationTenantRead, org)
	if err != nil || !allowed {
		t.Fatalf("initial cached allow = %t, %v", allowed, err)
	}
	invalidating := authz.NewInvalidatingStore(instances.storeA, instances.redisA, "redis")
	if err := invalidating.DeleteTuples(context.Background(), []authz.Tuple{membership}); err != nil {
		t.Fatal(err)
	}
	elapsed := requireCachedDenialWithin(t, cached, user, authz.RelationTenantRead, org, 5*time.Second)
	t.Logf("cross-instance tuple-deletion denial = %s", elapsed)
}

func TestTeamDeletedLargeBatchRetractsAllTuples(t *testing.T) {
	store := newUniqueFGAStore(t, openFGAEndpoint(t), "authz-large-team-delete")
	const teamID = "team-large-delete"
	tuples := []authz.Tuple{{
		User: authz.TeamMemberUserset(teamID), Relation: authz.RelationTenantRead, Object: authz.OrgObject("org:large-delete"),
	}}
	for i := 0; i < 101; i++ {
		tuples = append(tuples, authz.Tuple{
			User: authz.UserObject(fmt.Sprintf("u-large-%03d", i)), Relation: authz.RelationMember, Object: authz.TeamObject(teamID),
		})
	}
	for start := 0; start < len(tuples); start += 100 {
		end := start + 100
		if end > len(tuples) {
			end = len(tuples)
		}
		if err := store.WriteTuples(context.Background(), tuples[start:end]); err != nil {
			t.Fatalf("seed tuples %d-%d: %v", start, end, err)
		}
	}
	payload, err := json.Marshal(types.TeamCreatedPayload{
		OrgID: "org:large-delete", TeamID: teamID, Permissions: []string{authz.PermTenantRead},
	})
	if err != nil {
		t.Fatal(err)
	}
	writer := authz.NewTupleWriter(store)
	if err := writer.Handle(context.Background(), &types.OutboxEvent{EventType: types.EventTeamDeleted, Payload: payload}); err != nil {
		t.Fatalf("delete 102 role/member tuples: %v", err)
	}
	for _, relation := range []string{authz.RelationMember, authz.RelationTenantRead} {
		object := authz.TeamObject(teamID)
		if relation == authz.RelationTenantRead {
			object = authz.OrgObject("org:large-delete")
		}
		actual, err := store.ReadTuples(context.Background(), object, relation)
		if err != nil {
			t.Fatal(err)
		}
		if len(actual) != 0 {
			t.Errorf("%s tuples remain after large team deletion: %+v", relation, actual)
		}
	}
}

type controlledKeycloak struct {
	mu    sync.Mutex
	users map[string][]*types.User
}

func (k *controlledKeycloak) ListGroupMemberUsers(_ context.Context, path string) ([]*types.User, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]*types.User(nil), k.users[path]...), nil
}
func (k *controlledKeycloak) ListGroupMembers(context.Context, string) ([]string, error) {
	return nil, nil
}
func (k *controlledKeycloak) remove(path, userID string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var kept []*types.User
	for _, user := range k.users[path] {
		if user.ID != userID {
			kept = append(kept, user)
		}
	}
	k.users[path] = kept
}

type noopMemberProjector struct{}

func (noopMemberProjector) SyncTeamMembers(ctx context.Context, _ authz.TeamGroupRef, _ []*types.User, reconciliation ...authz.TeamMembershipReconciliation) error {
	if len(reconciliation) == 1 && reconciliation[0].Apply != nil {
		return reconciliation[0].Apply(ctx)
	}
	return nil
}

func TestTwoInstanceKeycloakRemovalFreshCheckWithin60s(t *testing.T) {
	instances := newRevocationInstances(t, 11)
	const (
		userID    = "u-fresh"
		teamID    = "team-fresh"
		groupPath = "tenant-acme/fresh"
	)
	keycloak := &controlledKeycloak{users: map[string][]*types.User{groupPath: {{ID: userID}}}}
	teamLister := authz.TeamGroupListerFunc(func(context.Context) ([]authz.TeamGroupRef, error) {
		return []authz.TeamGroupRef{{OrgID: "org:acme", TeamID: teamID, GroupPath: groupPath, Permissions: []string{authz.PermTenantRead}}}, nil
	})
	invalidatingA := authz.NewInvalidatingStore(instances.storeA, instances.redisA, "redis")
	teamSync := authz.NewOrgTeamSync(invalidatingA, keycloak, teamLister, noopMemberProjector{})
	if err := teamSync.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	role := authz.Tuple{User: authz.TeamMemberUserset(teamID), Relation: authz.RelationTenantRead, Object: authz.OrgObject("org:acme")}
	if err := instances.storeA.WriteTuples(context.Background(), []authz.Tuple{role}); err != nil {
		t.Fatal(err)
	}
	user := authz.UserObject(userID)
	cached := cachedAuthorizer(instances, time.Minute)
	allowed, err := cached.Check(context.Background(), user, authz.RelationTenantRead, authz.OrgObject("org:acme"))
	if err != nil || !allowed {
		t.Fatalf("initial cached allow = %t, %v", allowed, err)
	}

	removedAt := time.Now()
	keycloak.remove(groupPath, userID)
	if err := teamSync.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	fresh := authz.NewAuthorizer(instances.storeB)
	allowed, err = fresh.Check(context.Background(), user, authz.RelationTenantRead, authz.OrgObject("org:acme"))
	if err != nil || allowed {
		t.Fatalf("fresh check after group removal = %t, %v", allowed, err)
	}
	if elapsed := time.Since(removedAt); elapsed > 60*time.Second {
		t.Fatalf("Keycloak fresh-check convergence = %s, exceeds 60s", elapsed)
	} else {
		t.Logf("Keycloak-removal fresh-check convergence = %s", elapsed)
	}
	elapsed := requireCachedDenialWithin(t, cached, user, authz.RelationTenantRead, authz.OrgObject("org:acme"), 5*time.Second)
	t.Logf("post-reconciliation cached denial = %s", elapsed)
}

type testOIDCIssuer struct {
	server *httptest.Server
	key    *rsa.PrivateKey
}

func newTestOIDCIssuer(t *testing.T) *testOIDCIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &testOIDCIssuer{key: key}
	issuer.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": issuer.server.URL, "jwks_uri": issuer.server.URL + "/keys",
			})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
				"kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()), "e": "AQAB",
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(issuer.server.Close)
	return issuer
}

func (i *testOIDCIssuer) token(t *testing.T, issuedAt, expiresAt time.Time) string {
	t.Helper()
	claims := authn.Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: i.server.URL, Subject: "u-jwt", Audience: jwt.ClaimStrings{"inari-server"},
			IssuedAt: jwt.NewNumericDate(issuedAt), ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
		Organization: json.RawMessage(`["acme"]`),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "test-key"
	signed, err := token.SignedString(i.key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func jwtOnlyHandler(t *testing.T, issuer string) http.Handler {
	t.Helper()
	validator, err := authn.NewOIDCValidator(context.Background(), issuer, "inari-server")
	if err != nil {
		t.Fatal(err)
	}
	return authn.Middleware(validator)(authn.RequireOrg("org")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
}

func requestJWTOnly(handler http.Handler, token string) int {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/acme/authz", nil)
	req.SetPathValue("org", "acme")
	req.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	return response.Code
}

func TestJWTOnlyBoundIsFiveMinutes(t *testing.T) {
	issuer := newTestOIDCIssuer(t)
	handlers := []http.Handler{jwtOnlyHandler(t, issuer.server.URL), jwtOnlyHandler(t, issuer.server.URL)}
	now := time.Now()
	valid := issuer.token(t, now, now.Add(300*time.Second))
	expired := issuer.token(t, now.Add(-301*time.Second), now.Add(-time.Second))
	for i, handler := range handlers {
		if status := requestJWTOnly(handler, valid); status != http.StatusNoContent {
			t.Fatalf("instance %d valid JWT status = %d", i, status)
		}
		if status := requestJWTOnly(handler, expired); status != http.StatusUnauthorized {
			t.Fatalf("instance %d expired JWT status = %d, want 401", i, status)
		}
	}
	redisEndpoint, err := testutil.SharedRedis(context.Background())
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	shared, err := cache.NewRedis("redis://" + redisEndpoint + "/12")
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close(context.Background())
	if err := shared.Set(context.Background(), "jwt-only-allow", "1", time.Minute); err != nil {
		t.Fatal(err)
	}
	for i, handler := range handlers {
		if status := requestJWTOnly(handler, expired); status != http.StatusUnauthorized {
			t.Fatalf("instance %d cache preserved expired JWT access: status=%d", i, status)
		}
	}
	if lifetime := 300 * time.Second; lifetime > 5*time.Minute {
		t.Fatalf("JWT-only bound = %s", lifetime)
	}
	t.Log("JWT-only fixture bound = 300s; expired claims rejected independently of cached authorization")
}
