package rice

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/authn"
	serverTypes "github.com/7K-Inari/inari-server/internal/types"
)

var errUnexpectedHTTPStoreCall = errors.New("unexpected RICE HTTP store call")

type httpOwnershipCall struct {
	scope, orgID string
	id           uuid.UUID
}

type httpListCall struct {
	scope, orgID, status, after string
	limit                       int
}

type httpRevisionsCall struct {
	scope, orgID string
	id           uuid.UUID
	after        int64
	limit        int
}

type fakeHTTPStore struct {
	calls []string

	proposal          Proposal
	getErr            error
	getCalls          []httpOwnershipCall
	ownerScope        string
	ownerOrgID        string
	ownerErr          error
	ownerCalls        []uuid.UUID
	listItems         []Proposal
	listNext          string
	listErr           error
	listCalls         []httpListCall
	revisionItems     []Revision
	revisionNext      string
	revisionErr       error
	revisionPageCalls []httpRevisionsCall
}

func (f *fakeHTTPStore) Get(_ context.Context, ownerScope, orgID string, id uuid.UUID) (Proposal, error) {
	f.calls = append(f.calls, "get")
	f.getCalls = append(f.getCalls, httpOwnershipCall{scope: ownerScope, orgID: orgID, id: id})
	return f.proposal, f.getErr
}

func (f *fakeHTTPStore) ListPage(_ context.Context, ownerScope, orgID, status, after string, limit int) ([]Proposal, string, error) {
	f.calls = append(f.calls, "list")
	f.listCalls = append(f.listCalls, httpListCall{scope: ownerScope, orgID: orgID, status: status, after: after, limit: limit})
	return f.listItems, f.listNext, f.listErr
}

func (f *fakeHTTPStore) ProposalOwner(_ context.Context, id uuid.UUID) (string, string, error) {
	f.calls = append(f.calls, "owner")
	f.ownerCalls = append(f.ownerCalls, id)
	return f.ownerScope, f.ownerOrgID, f.ownerErr
}

func (f *fakeHTTPStore) RevisionsPage(_ context.Context, ownerScope, orgID string, id uuid.UUID, after int64, limit int) ([]Revision, string, error) {
	f.calls = append(f.calls, "revisions")
	f.revisionPageCalls = append(f.revisionPageCalls, httpRevisionsCall{scope: ownerScope, orgID: orgID, id: id, after: after, limit: limit})
	return f.revisionItems, f.revisionNext, f.revisionErr
}

func (f *fakeHTTPStore) Create(context.Context, CreateInput) (Proposal, error) {
	return Proposal{}, errUnexpectedHTTPStoreCall
}

func (f *fakeHTTPStore) UpdateDraft(context.Context, string, string, uuid.UUID, int64, string, string, string) (Proposal, error) {
	return Proposal{}, errUnexpectedHTTPStoreCall
}

func (f *fakeHTTPStore) RefreshReach(context.Context, string, string, uuid.UUID, int64, string, adoption.Window, string) (Proposal, error) {
	return Proposal{}, errUnexpectedHTTPStoreCall
}

func (f *fakeHTTPStore) UpdateScores(context.Context, string, string, uuid.UUID, int64, float64, int, float64, string) (Proposal, error) {
	return Proposal{}, errUnexpectedHTTPStoreCall
}

func (f *fakeHTTPStore) Finalize(context.Context, string, string, uuid.UUID, int64, string) (Proposal, error) {
	return Proposal{}, errUnexpectedHTTPStoreCall
}

type fakeHTTPAuthorization struct {
	identity *authn.Identity
	err      error
}

func (f fakeHTTPAuthorization) AuthorizePlatform(context.Context) (*authn.Identity, error) {
	return f.identity, f.err
}

func (f fakeHTTPAuthorization) AuthorizeOrganization(context.Context, string, string) (*serverTypes.Organization, *authn.Identity, error) {
	return nil, nil, errors.New("unexpected organization authorization")
}

func TestPlatformGetUsesResolvedExactOwnership(t *testing.T) {
	for _, test := range []struct {
		name  string
		scope string
		orgID string
	}{
		{name: "organization", scope: "organization", orgID: "org:a"},
		{name: "instance", scope: "instance"},
	} {
		t.Run(test.name, func(t *testing.T) {
			id := uuid.New()
			store := &fakeHTTPStore{
				ownerScope: test.scope,
				ownerOrgID: test.orgID,
				proposal:   Proposal{ID: id, OwnerScope: test.scope, OrgID: test.orgID},
			}
			handler := &Handler{store: store, auth: fakeHTTPAuthorization{identity: &authn.Identity{Subject: "admin"}}}

			out, err := handler.getPlatform(context.Background(), &platformIDInput{ID: id.String()})
			if err != nil {
				t.Fatalf("getPlatform: %v", err)
			}
			if out.Body.ID != id {
				t.Fatalf("proposal ID = %s, want %s", out.Body.ID, id)
			}
			if !slices.Equal(store.calls, []string{"owner", "get"}) {
				t.Fatalf("store calls = %v, want [owner get]", store.calls)
			}
			if len(store.ownerCalls) != 1 || store.ownerCalls[0] != id {
				t.Fatalf("ProposalOwner calls = %v, want [%s]", store.ownerCalls, id)
			}
			wantGet := httpOwnershipCall{scope: test.scope, orgID: test.orgID, id: id}
			if len(store.getCalls) != 1 || store.getCalls[0] != wantGet {
				t.Fatalf("Get calls = %+v, want exact ownership %+v", store.getCalls, wantGet)
			}
		})
	}
}

func TestPlatformListUsesSetBasedPages(t *testing.T) {
	after := uuid.New().String()
	for _, test := range []struct {
		name      string
		orgFilter string
		wantScope string
		items     []Proposal
	}{
		{
			name:      "organization and instance proposals",
			wantScope: "",
			items: []Proposal{
				{ID: uuid.New(), OwnerScope: "organization", OrgID: "org:a"},
				{ID: uuid.New(), OwnerScope: "instance"},
			},
		},
		{
			name:      "organization filter",
			orgFilter: "org:a",
			wantScope: "organization",
			items:     []Proposal{{ID: uuid.New(), OwnerScope: "organization", OrgID: "org:a"}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			next := uuid.New().String()
			store := &fakeHTTPStore{listItems: test.items, listNext: next}
			handler := &Handler{store: store, auth: fakeHTTPAuthorization{identity: &authn.Identity{Subject: "admin"}}}
			in := &platformListInput{Org: test.orgFilter, Status: "draft", Cursor: encodeRiceListCursor(test.wantScope, test.orgFilter, "draft", after), Limit: 2}

			out, err := handler.listPlatform(context.Background(), in)
			if err != nil {
				t.Fatalf("listPlatform: %v", err)
			}
			wantCall := httpListCall{scope: test.wantScope, orgID: test.orgFilter, status: "draft", after: after, limit: 2}
			if len(store.listCalls) != 1 || store.listCalls[0] != wantCall {
				t.Fatalf("ListPage calls = %+v, want %+v", store.listCalls, wantCall)
			}
			if len(out.Body.Items) != len(test.items) {
				t.Fatalf("list output = %+v, want %d items", out.Body, len(test.items))
			}
			decodedNext, err := decodeRiceListCursor(out.Body.NextCursor, test.wantScope, test.orgFilter, "draft")
			if err != nil || decodedNext != next {
				t.Fatalf("next cursor = %q decoded=%q err=%v, want %q", out.Body.NextCursor, decodedNext, err, next)
			}
		})
	}
}

func TestPlatformRevisionsDelegatesBoundedPage(t *testing.T) {
	id := uuid.New()
	store := &fakeHTTPStore{
		ownerScope:    "organization",
		ownerOrgID:    "org:a",
		revisionItems: []Revision{{Revision: 9}, {Revision: 10}},
		revisionNext:  "10",
	}
	handler := &Handler{store: store, auth: fakeHTTPAuthorization{identity: &authn.Identity{Subject: "admin"}}}

	out, err := handler.revisionsPlatform(context.Background(), &platformRevisionsInput{ID: id.String(), After: 8, Limit: 2})
	if err != nil {
		t.Fatalf("revisionsPlatform: %v", err)
	}
	if !slices.Equal(store.calls, []string{"owner", "revisions"}) {
		t.Fatalf("store calls = %v, want owner resolution and one bounded page", store.calls)
	}
	wantCall := httpRevisionsCall{scope: "organization", orgID: "org:a", id: id, after: 8, limit: 2}
	if len(store.revisionPageCalls) != 1 || store.revisionPageCalls[0] != wantCall {
		t.Fatalf("RevisionsPage calls = %+v, want %+v", store.revisionPageCalls, wantCall)
	}
	if len(store.getCalls) != 0 {
		t.Fatalf("revision history unexpectedly read proposal heads: %+v", store.getCalls)
	}
	if len(out.Body.Items) != 2 || out.Body.Items[0].Revision != 9 || out.Body.Items[1].Revision != 10 || out.Body.NextCursor != "10" {
		t.Fatalf("revision output = %+v, want bounded page and store cursor", out.Body)
	}
}

func TestProposalListPreservesInfrastructureErrors(t *testing.T) {
	infrastructureErr := errors.New("database unavailable")
	handler := &Handler{store: &fakeHTTPStore{listErr: infrastructureErr}}
	if _, err := handler.list(context.Background(), "organization", "org:a", "", "", 25); !errors.Is(err, infrastructureErr) {
		t.Fatalf("list error = %v, want original infrastructure failure", err)
	}
	var statusErr huma.StatusError
	handler = &Handler{store: &fakeHTTPStore{listErr: ErrInvalidListQuery}}
	if _, err := handler.list(context.Background(), "organization", "org:a", "", "", 25); !errors.As(err, &statusErr) || statusErr.GetStatus() != 400 {
		t.Fatalf("validation error = %v, want HTTP 400", err)
	}
}

func TestProposalListCursorIsBoundToFilters(t *testing.T) {
	after := uuid.New().String()
	cursor := encodeRiceListCursor("organization", "org:a", "draft", after)
	if got, err := decodeRiceListCursor(cursor, "organization", "org:a", "draft"); err != nil || got != after {
		t.Fatalf("matching cursor decoded=%q err=%v", got, err)
	}
	for _, filters := range []struct{ scope, orgID, status string }{
		{scope: "organization", orgID: "org:b", status: "draft"},
		{scope: "organization", orgID: "org:a", status: "finalized"},
		{scope: "", orgID: "", status: "draft"},
	} {
		if _, err := decodeRiceListCursor(cursor, filters.scope, filters.orgID, filters.status); err == nil {
			t.Errorf("cursor accepted changed filters %+v", filters)
		}
	}
}

func TestProposalMetadataRejectsPostgreSQLInvalidText(t *testing.T) {
	invalidUTF8 := string([]byte{0xff})
	for _, test := range []struct{ title, description string }{
		{title: "bad\x00title"},
		{title: "valid", description: "bad\x00description"},
		{title: invalidUTF8},
		{title: "valid", description: invalidUTF8},
	} {
		if err := validateMetadata(test.title, test.description); err == nil {
			t.Errorf("validateMetadata(%q,%q) accepted invalid text", test.title, test.description)
		}
	}
}
