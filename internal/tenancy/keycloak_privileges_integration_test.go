//go:build integration

package tenancy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/testutil"
)

var keycloakGranularRoles = []string{
	"manage-organizations", "view-organizations", "query-organizations",
	"manage-users", "view-users", "query-users",
	"manage-clients", "view-clients", "query-clients",
	"manage-identity-providers", "view-identity-providers",
	"query-groups", "view-realm",
}

type keycloakRole struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type keycloakMatrixAPI struct {
	t      *testing.T
	base   string
	client *http.Client
}

func newKeycloakMatrixAPI(t *testing.T, base string) *keycloakMatrixAPI {
	t.Helper()
	return &keycloakMatrixAPI{t: t, base: strings.TrimRight(base, "/"), client: &http.Client{Timeout: 30 * time.Second}}
}

func (a *keycloakMatrixAPI) request(method, path, token string, body any) (int, []byte) {
	a.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			a.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, a.base+path, reader)
	if err != nil {
		a.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		a.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		a.t.Fatal(err)
	}
	return resp.StatusCode, raw
}

func (a *keycloakMatrixAPI) expect(method, path, token string, body any, wanted ...int) []byte {
	a.t.Helper()
	status, raw := a.request(method, path, token, body)
	if !slices.Contains(wanted, status) {
		a.t.Fatalf("%s %s: status %d, want %v: %s", method, path, status, wanted, raw)
	}
	return raw
}

func (a *keycloakMatrixAPI) token(realm, clientID, secret string) string {
	a.t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		a.base+"/realms/"+realm+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		a.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := a.client.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		a.t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || body.AccessToken == "" {
		a.t.Fatalf("client token %s/%s: status %d", realm, clientID, resp.StatusCode)
	}
	return body.AccessToken
}

func (a *keycloakMatrixAPI) bootstrapToken(username, password string) string {
	a.t.Helper()
	form := url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {username}, "password": {password}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		a.base+"/realms/master/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		a.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := a.client.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		a.t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || body.AccessToken == "" {
		a.t.Fatalf("bootstrap token: status %d", resp.StatusCode)
	}
	return body.AccessToken
}

func decodeKeycloakValue[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var value T
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func (a *keycloakMatrixAPI) clientUUID(token, realm, clientID string) string {
	a.t.Helper()
	raw := a.expect(http.MethodGet, "/admin/realms/"+realm+"/clients?clientId="+url.QueryEscape(clientID), token, nil, http.StatusOK)
	clients := decodeKeycloakValue[[]struct {
		ID string `json:"id"`
	}](a.t, raw)
	if len(clients) != 1 || clients[0].ID == "" {
		a.t.Fatalf("client %s/%s lookup = %+v", realm, clientID, clients)
	}
	return clients[0].ID
}

func (a *keycloakMatrixAPI) userID(token, realm, username string) string {
	a.t.Helper()
	raw := a.expect(http.MethodGet, "/admin/realms/"+realm+"/users?exact=true&username="+url.QueryEscape(username), token, nil, http.StatusOK)
	users := decodeKeycloakValue[[]struct {
		ID string `json:"id"`
	}](a.t, raw)
	if len(users) != 1 || users[0].ID == "" {
		a.t.Fatalf("user %s lookup = %+v", username, users)
	}
	return users[0].ID
}

type keycloakTestClient struct {
	id              string
	secret          string
	serviceAccount  string
	assignedClient  []string
	assignedRealm   []string
	realmManagement string
}

func (a *keycloakMatrixAPI) createRealmClient(token, realm, clientID, secret string, roles []string) keycloakTestClient {
	a.t.Helper()
	a.expect(http.MethodPost, "/admin/realms/"+realm+"/clients", token, map[string]any{
		"clientId": clientID, "secret": secret, "enabled": true, "publicClient": false,
		"serviceAccountsEnabled": true, "standardFlowEnabled": false, "directAccessGrantsEnabled": false,
	}, http.StatusCreated)
	uuid := a.clientUUID(token, realm, clientID)
	raw := a.expect(http.MethodGet, "/admin/realms/"+realm+"/clients/"+uuid+"/service-account-user", token, nil, http.StatusOK)
	serviceAccount := decodeKeycloakValue[struct {
		ID string `json:"id"`
	}](a.t, raw).ID
	realmManagement := a.clientUUID(token, realm, "realm-management")
	availableRaw := a.expect(http.MethodGet,
		"/admin/realms/"+realm+"/users/"+serviceAccount+"/role-mappings/clients/"+realmManagement+"/available", token, nil, http.StatusOK)
	available := decodeKeycloakValue[[]keycloakRole](a.t, availableRaw)
	selected := make([]keycloakRole, 0, len(roles))
	for _, wanted := range roles {
		found := false
		for _, role := range available {
			if role.Name == wanted {
				selected = append(selected, role)
				found = true
				break
			}
		}
		if !found {
			a.t.Fatalf("required granular role %q is unavailable", wanted)
		}
	}
	a.expect(http.MethodPost, "/admin/realms/"+realm+"/users/"+serviceAccount+"/role-mappings/clients/"+realmManagement,
		token, selected, http.StatusNoContent)
	assignedRaw := a.expect(http.MethodGet,
		"/admin/realms/"+realm+"/users/"+serviceAccount+"/role-mappings/clients/"+realmManagement, token, nil, http.StatusOK)
	assigned := decodeKeycloakValue[[]keycloakRole](a.t, assignedRaw)
	if len(assigned) != len(roles) {
		a.t.Fatalf("assigned client roles = %+v, want exactly %v", assigned, roles)
	}
	result := keycloakTestClient{id: clientID, secret: secret, serviceAccount: serviceAccount, realmManagement: realmManagement}
	for _, role := range assigned {
		result.assignedClient = append(result.assignedClient, role.Name)
		if !slices.Contains(roles, role.Name) {
			a.t.Fatalf("unexpected role %q assigned to %s", role.Name, clientID)
		}
	}
	return result
}

func (a *keycloakMatrixAPI) createProvisioner(token string) keycloakTestClient {
	a.t.Helper()
	clientID := "matrix-realm-provisioner"
	a.expect(http.MethodPost, "/admin/realms/master/clients", token, map[string]any{
		"clientId": clientID, "secret": "matrix-provisioner-secret", "enabled": true, "publicClient": false,
		"serviceAccountsEnabled": true, "standardFlowEnabled": false, "directAccessGrantsEnabled": false,
	}, http.StatusCreated)
	uuid := a.clientUUID(token, "master", clientID)
	raw := a.expect(http.MethodGet, "/admin/realms/master/clients/"+uuid+"/service-account-user", token, nil, http.StatusOK)
	serviceAccount := decodeKeycloakValue[struct {
		ID string `json:"id"`
	}](a.t, raw).ID
	roleRaw := a.expect(http.MethodGet, "/admin/realms/master/roles/create-realm", token, nil, http.StatusOK)
	role := decodeKeycloakValue[keycloakRole](a.t, roleRaw)
	a.expect(http.MethodPost, "/admin/realms/master/users/"+serviceAccount+"/role-mappings/realm", token, []keycloakRole{role}, http.StatusNoContent)
	assignedRaw := a.expect(http.MethodGet, "/admin/realms/master/users/"+serviceAccount+"/role-mappings/realm", token, nil, http.StatusOK)
	assigned := decodeKeycloakValue[[]keycloakRole](a.t, assignedRaw)
	var defaults []keycloakRole
	for _, assignedRole := range assigned {
		if assignedRole.Name != "create-realm" {
			defaults = append(defaults, assignedRole)
		}
	}
	if len(defaults) > 0 {
		a.expect(http.MethodDelete, "/admin/realms/master/users/"+serviceAccount+"/role-mappings/realm", token, defaults, http.StatusNoContent)
	}
	assignedRaw = a.expect(http.MethodGet, "/admin/realms/master/users/"+serviceAccount+"/role-mappings/realm", token, nil, http.StatusOK)
	assigned = decodeKeycloakValue[[]keycloakRole](a.t, assignedRaw)
	result := keycloakTestClient{id: clientID, secret: "matrix-provisioner-secret", serviceAccount: serviceAccount}
	for _, assignedRole := range assigned {
		result.assignedRealm = append(result.assignedRealm, assignedRole.Name)
	}
	if len(result.assignedRealm) != 1 || result.assignedRealm[0] != "create-realm" {
		a.t.Fatalf("provisioner roles = %v, want exactly create-realm", result.assignedRealm)
	}
	return result
}

func TestKeycloakReducedPrivilegeMatrix(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	shared, err := testutil.SharedKeycloakServer(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	api := newKeycloakMatrixAPI(t, shared.BaseURL)
	bootstrap := api.bootstrapToken(shared.AdminUsername, shared.AdminPassword)
	api.expect(http.MethodPost, "/admin/realms", bootstrap, map[string]any{
		"realm": "inari", "enabled": true, "organizationsEnabled": true, "accessTokenLifespan": 300,
	}, http.StatusCreated)
	api.expect(http.MethodPost, "/admin/realms/inari/users", bootstrap, map[string]any{
		"username": "matrix-user", "email": "matrix@example.com", "firstName": "Matrix", "lastName": "User", "enabled": true,
	}, http.StatusCreated)
	userID := api.userID(bootstrap, "inari", "matrix-user")

	granular := api.createRealmClient(bootstrap, "inari", "matrix-granular-admin", "matrix-granular-secret", keycloakGranularRoles)
	granularAdmin := NewKeycloakAdmin(shared.BaseURL, "inari", granular.id, granular.secret)
	hardenedRoles := append(slices.Clone(keycloakGranularRoles), "manage-realm")
	hardened := api.createRealmClient(bootstrap, "inari", "matrix-hardened-admin", "matrix-hardened-secret", hardenedRoles)
	runKeycloakEndpointMatrix(ctx, t, api, granularAdmin, userID)
	t.Run("manage-realm is the minimal partial-export fallback", func(t *testing.T) {
		token := api.token("inari", hardened.id, hardened.secret)
		raw := api.expect(http.MethodPost,
			"/admin/realms/inari/partial-export?exportClients=true&exportGroupsAndRoles=true", token, nil, http.StatusOK)
		realm := decodeKeycloakValue[struct {
			Realm string `json:"realm"`
		}](t, raw)
		if realm.Realm != "inari" {
			t.Fatalf("realm = %q", realm.Realm)
		}
	})

	t.Run("reduced client cannot escalate or administer master", func(t *testing.T) {
		token := api.token("inari", hardened.id, hardened.secret)
		realmAdminRaw := api.expect(http.MethodGet,
			"/admin/realms/inari/clients/"+hardened.realmManagement+"/roles/realm-admin", bootstrap, nil, http.StatusOK)
		realmAdmin := decodeKeycloakValue[keycloakRole](t, realmAdminRaw)
		status, body := api.request(http.MethodPost,
			"/admin/realms/inari/users/"+hardened.serviceAccount+"/role-mappings/clients/"+hardened.realmManagement,
			token, []keycloakRole{realmAdmin})
		if status != http.StatusForbidden {
			t.Fatalf("realm-admin assignment = %d, want 403: %s", status, body)
		}
		status, _ = api.request(http.MethodPost, "/admin/realms/inari/users/"+userID+"/impersonation", token, nil)
		if status != http.StatusForbidden {
			t.Fatalf("impersonation = %d, want 403", status)
		}
		status, _ = api.request(http.MethodGet, "/admin/realms/inari/events", token, nil)
		if status != http.StatusForbidden {
			t.Fatalf("event administration = %d, want 403", status)
		}
		status, _ = api.request(http.MethodGet, "/admin/realms/master", token, nil)
		if status != http.StatusForbidden {
			t.Fatalf("existing master administration = %d, want 403", status)
		}
		for _, forbidden := range []string{"realm-admin", "impersonation", "manage-events", "manage-authorization"} {
			if slices.Contains(hardened.assignedClient, forbidden) {
				t.Fatalf("forbidden standing role assigned: %s", forbidden)
			}
		}
	})

	t.Run("master provisioner is isolated to created realms", func(t *testing.T) {
		provisioner := api.createProvisioner(bootstrap)
		token := api.token("master", provisioner.id, provisioner.secret)
		api.expect(http.MethodPost, "/admin/realms", token, map[string]any{"realm": "matrix-created", "enabled": true}, http.StatusCreated)
		api.expect(http.MethodPost, "/admin/realms/matrix-created/roles", token,
			map[string]any{"name": "created-realm-write-proof"}, http.StatusCreated)
		status, body := api.request(http.MethodPost, "/admin/realms/inari/roles", token,
			map[string]any{"name": "forbidden-existing-realm-write"})
		if status == http.StatusCreated {
			api.expect(http.MethodDelete, "/admin/realms/inari/roles/forbidden-existing-realm-write", bootstrap, nil, http.StatusNoContent)
		}
		if status != http.StatusForbidden {
			t.Fatalf("provisioner existing-inari write = %d, want 403: %s", status, body)
		}
		status, body = api.request(http.MethodPost, "/admin/realms/master/roles", token,
			map[string]any{"name": "forbidden-master-write"})
		if status == http.StatusCreated {
			api.expect(http.MethodDelete, "/admin/realms/master/roles/forbidden-master-write", bootstrap, nil, http.StatusNoContent)
		}
		if status != http.StatusForbidden {
			t.Fatalf("provisioner master write = %d, want 403: %s", status, body)
		}
		api.expect(http.MethodDelete, "/admin/realms/matrix-created", bootstrap, nil, http.StatusNoContent)
	})
}

func runKeycloakEndpointMatrix(ctx context.Context, t *testing.T, api *keycloakMatrixAPI, admin *KeycloakAdmin, userID string) {
	t.Helper()
	step := func(name string, fn func() error) {
		t.Helper()
		if err := fn(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	var orgID, groupID string
	step("realm and managed-client token security", func() error { return admin.ValidateRealmSecurity(ctx, 300) })
	step("create organization", func() error {
		var err error
		orgID, err = admin.CreateOrganization(ctx, "matrix-org", "Matrix Org")
		return err
	})
	step("ensure organization after conflict", func() error {
		_, err := admin.EnsureOrganization(ctx, "matrix-org", "Matrix Org")
		return err
	})
	step("update organization", func() error { return admin.UpdateOrganization(ctx, orgID, "Matrix Updated") })
	step("update organization attributes", func() error {
		return admin.UpdateOrganizationAttributes(ctx, orgID, map[string][]string{"matrix": {"true"}})
	})
	step("read organization attributes", func() error {
		attributes, err := admin.OrganizationAttributes(ctx, orgID)
		if err == nil && !slices.Contains(attributes["matrix"], "true") {
			return fmt.Errorf("attributes = %v", attributes)
		}
		return err
	})
	step("set organization domains", func() error { return admin.SetOrgDomains(ctx, orgID, []string{"matrix.example.com"}) })
	step("create nested group", func() error {
		var err error
		groupID, err = admin.CreateGroup(ctx, "tenant-matrix/members")
		return err
	})
	step("resolve group UUID", func() error {
		resolved, err := admin.GroupID(ctx, "tenant-matrix/members")
		if err == nil && resolved != groupID {
			return fmt.Errorf("resolved %q, want %q", resolved, groupID)
		}
		return err
	})
	step("add organization member", func() error { return admin.AddOrganizationMember(ctx, orgID, userID) })
	step("list organization aliases", func() error {
		aliases, err := admin.ListOrganizations(ctx, userID)
		if err == nil && !slices.Contains(aliases, "matrix-org") {
			return fmt.Errorf("aliases = %v", aliases)
		}
		return err
	})
	step("list organization members", func() error {
		members, err := admin.ListOrganizationMembers(ctx, orgID)
		if err == nil && len(members) != 1 {
			return fmt.Errorf("members = %d", len(members))
		}
		return err
	})
	step("add group member", func() error { return admin.AddGroupMember(ctx, "tenant-matrix/members", userID) })
	step("list group members", func() error {
		members, err := admin.ListGroupMembers(ctx, "tenant-matrix/members")
		if err == nil && !slices.Contains(members, userID) {
			return fmt.Errorf("members = %v", members)
		}
		return err
	})
	step("list group member profiles", func() error {
		members, err := admin.ListGroupMemberUsers(ctx, "tenant-matrix/members")
		if err == nil && len(members) != 1 {
			return fmt.Errorf("profiles = %d", len(members))
		}
		return err
	})
	step("get user", func() error { _, err := admin.GetUser(ctx, userID); return err })
	step("get user by email", func() error { _, err := admin.GetUserByEmail(ctx, "matrix@example.com"); return err })
	step("remove group member", func() error { return admin.RemoveGroupMember(ctx, "tenant-matrix/members", userID) })
	step("remove organization member", func() error { return admin.RemoveOrganizationMember(ctx, orgID, userID) })

	broker := BrokerIdPSpec{Alias: "org-matrix-oidc", IssuerURL: "https://idp.example.com", ClientID: "matrix-broker",
		ClientSecret: "matrix-broker-secret", EmailClaim: "email", GroupsClaim: "groups", OrgGroupPath: "tenant-matrix/members"}
	step("create identity provider and mappers", func() error { return admin.CreateIdP(ctx, broker) })
	step("update identity provider and mappers", func() error { return admin.UpdateIdP(ctx, broker) })
	step("link identity provider", func() error { return admin.LinkIdPToOrg(ctx, orgID, broker.Alias) })
	step("unlink identity provider", func() error { return admin.UnlinkIdPFromOrg(ctx, orgID, broker.Alias) })
	step("delete identity provider", func() error { return admin.DeleteIdP(ctx, broker.Alias) })

	step("create agent client", func() error { _, err := admin.CreateClusterClient(ctx, "matrix-cluster"); return err })
	step("read agent client secret", func() error { _, err := admin.ClusterClientSecret(ctx, "cluster-matrix-cluster"); return err })
	step("create tunnel client", func() error { _, err := admin.CreateTunnelClient(ctx, "matrix-cluster"); return err })
	step("disable tunnel client", func() error { return admin.DisableTunnelClient(ctx, "matrix-cluster") })
	step("revoke tunnel client", func() error { return admin.RevokeTunnelClient(ctx, "matrix-cluster") })
	spec := ClientSpec{ClientID: "org-matrix-service", Name: "Matrix Service", ClientType: ClientTypeService,
		Audiences: []string{"inari-server"}, Scopes: []string{"matrix-scope"}, Enabled: true}
	step("create generic confidential client and scopes", func() error { _, err := admin.CreateClient(ctx, spec); return err })
	step("get generic client", func() error {
		got, err := admin.GetClient(ctx, spec.ClientID)
		if err == nil && got == nil {
			return fmt.Errorf("client is absent")
		}
		return err
	})
	spec.Name = "Matrix Service Updated"
	step("update generic client and scopes", func() error { return admin.UpdateClient(ctx, spec) })
	step("read generic client secret", func() error { _, err := admin.ClientSecret(ctx, spec.ClientID); return err })
	step("rotate generic client secret", func() error { _, err := admin.RotateClientSecret(ctx, spec.ClientID); return err })
	step("disable generic client", func() error { return admin.DisableClient(ctx, spec.ClientID) })
	step("create cluster Dex client", func() error {
		_, _, err := admin.CreateClusterDexClient(ctx, "matrix-cluster", "https://dex.example.com", []string{"inari-server"})
		return err
	})
	step("partial realm export", func() error {
		token, err := admin.adminToken(ctx)
		if err != nil {
			return err
		}
		status, _ := api.request(http.MethodPost,
			"/admin/realms/inari/partial-export?exportClients=true&exportGroupsAndRoles=true", token, nil)
		if status != http.StatusForbidden {
			return fmt.Errorf("partial export without manage-realm = %d, want 403", status)
		}
		return nil
	})
	step("delete group by UUID", func() error { return admin.DeleteGroupByID(ctx, groupID) })
	step("delete group by path", func() error { return admin.DeleteGroup(ctx, "tenant-matrix") })
	step("delete organization", func() error { return admin.DeleteOrganization(ctx, orgID) })
}
