package tenancy

import (
	"context"
	"errors"
	"testing"
)

type curatorGroupFunc func(context.Context, string) ([]string, error)

func (f curatorGroupFunc) ListGroupMembers(ctx context.Context, group string) ([]string, error) {
	return f(ctx, group)
}

func TestPlatformCuratorProviderUsesOnlyDedicatedFreshGroup(t *testing.T) {
	calls := 0
	provider, err := NewPlatformCuratorProvider(curatorGroupFunc(func(_ context.Context, group string) ([]string, error) {
		calls++
		if group != "platform-catalog-curators" {
			t.Fatalf("group = %q", group)
		}
		return []string{"curator-user"}, nil
	}), "platform-catalog-curators")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		user string
		want bool
	}{
		{user: "curator-user", want: true},
		{user: "tenant-admin", want: false},
		{user: "break-glass", want: false},
	} {
		got, err := provider.IsPlatformCatalogCurator(context.Background(), test.user)
		if err != nil || got != test.want {
			t.Errorf("IsPlatformCatalogCurator(%q) = %t, %v; want %t", test.user, got, err, test.want)
		}
	}
	if calls != 3 {
		t.Fatalf("fresh group reads = %d, want 3", calls)
	}
}

func TestPlatformCuratorProviderFailsClosed(t *testing.T) {
	want := errors.New("keycloak unavailable")
	provider, err := NewPlatformCuratorProvider(curatorGroupFunc(func(context.Context, string) ([]string, error) {
		return nil, want
	}), "platform-catalog-curators")
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := provider.IsPlatformCatalogCurator(context.Background(), "curator-user")
	if allowed || !errors.Is(err, want) {
		t.Fatalf("curator error = %t, %v; want fail-closed %v", allowed, err, want)
	}
	if _, err := NewPlatformCuratorProvider(nil, "platform-catalog-curators"); err == nil {
		t.Fatal("nil group reader accepted")
	}
	if _, err := NewPlatformCuratorProvider(curatorGroupFunc(func(context.Context, string) ([]string, error) { return nil, nil }), " "); err == nil {
		t.Fatal("empty dedicated group accepted")
	}
}
