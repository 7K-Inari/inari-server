package platformresources

import (
	"context"
	"errors"
	"testing"
)

type curatorGroupMembers struct {
	members map[string][]string
	groups  []string
	err     error
}

func (m *curatorGroupMembers) ListGroupMembers(_ context.Context, group string) ([]string, error) {
	m.groups = append(m.groups, group)
	if m.err != nil {
		return nil, m.err
	}
	return append([]string(nil), m.members[group]...), nil
}

func curatorTestConfig() PlatformCatalogCuratorConfig {
	return PlatformCatalogCuratorConfig{
		Group: "platform-catalog-curators", PlatformAdminGroup: "platform-admins",
		PlatformOperatorGroup: "tenant-platform/platform-team", BreakGlassGroup: "break-glass",
	}
}

func TestPlatformCatalogCuratorProviderUsesOnlyFreshDedicatedMembership(t *testing.T) {
	members := &curatorGroupMembers{members: map[string][]string{
		"platform-catalog-curators":     {"curator"},
		"platform-admins":               {"admin"},
		"tenant-platform/platform-team": {"operator"},
		"break-glass":                   {"root"},
	}}
	provider, err := NewPlatformCatalogCuratorProvider(members, curatorTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		user string
		want bool
	}{
		{user: "curator", want: true},
		{user: "admin", want: false},
		{user: "operator", want: false},
		{user: "root", want: false},
		{user: "tenant-admin", want: false},
	} {
		got, err := provider.IsPlatformCatalogCurator(context.Background(), test.user)
		if err != nil || got != test.want {
			t.Fatalf("IsPlatformCatalogCurator(%q) = %t, %v; want %t", test.user, got, err, test.want)
		}
	}
	for _, group := range members.groups {
		if group != "platform-catalog-curators" {
			t.Fatalf("provider consulted reserved group %q", group)
		}
	}

	members.members["platform-catalog-curators"] = nil
	allowed, err := provider.IsPlatformCatalogCurator(context.Background(), "curator")
	if err != nil || allowed {
		t.Fatalf("stale curator membership = %t, %v; want fresh revocation", allowed, err)
	}
	before := len(members.groups)
	allowed, err = provider.IsPlatformCatalogCurator(context.Background(), "")
	if err != nil || allowed || len(members.groups) != before {
		t.Fatalf("empty user = %t, %v, calls %d; want local denial without provider call", allowed, err, len(members.groups))
	}
}

func TestPlatformCatalogCuratorProviderConfigurationAndFailures(t *testing.T) {
	for _, mutate := range []func(*PlatformCatalogCuratorConfig){
		func(c *PlatformCatalogCuratorConfig) { c.Group = "" },
		func(c *PlatformCatalogCuratorConfig) { c.Group = c.PlatformAdminGroup },
		func(c *PlatformCatalogCuratorConfig) { c.Group = c.PlatformOperatorGroup },
		func(c *PlatformCatalogCuratorConfig) { c.Group = c.BreakGlassGroup },
		func(c *PlatformCatalogCuratorConfig) { c.Group = "/" + c.PlatformAdminGroup },
		func(c *PlatformCatalogCuratorConfig) { c.Group = c.PlatformAdminGroup + "/" },
		func(c *PlatformCatalogCuratorConfig) { c.Group = "/platform-catalog-curators" },
		func(c *PlatformCatalogCuratorConfig) { c.Group = "platform-catalog-curators/" },
		func(c *PlatformCatalogCuratorConfig) { c.Group = "platform-catalog//curators" },
		func(c *PlatformCatalogCuratorConfig) { c.PlatformAdminGroup = "/platform-admins" },
		func(c *PlatformCatalogCuratorConfig) { c.PlatformAdminGroup = "" },
		func(c *PlatformCatalogCuratorConfig) { c.PlatformOperatorGroup = "" },
		func(c *PlatformCatalogCuratorConfig) { c.BreakGlassGroup = "" },
	} {
		cfg := curatorTestConfig()
		mutate(&cfg)
		if _, err := NewPlatformCatalogCuratorProvider(&curatorGroupMembers{}, cfg); err == nil {
			t.Fatalf("invalid config accepted: %+v", cfg)
		}
	}
	if _, err := NewPlatformCatalogCuratorProvider(nil, curatorTestConfig()); err == nil {
		t.Fatal("nil group member provider was accepted")
	}
	backendErr := errors.New("membership unavailable")
	provider, err := NewPlatformCatalogCuratorProvider(&curatorGroupMembers{err: backendErr}, curatorTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := provider.IsPlatformCatalogCurator(context.Background(), "curator")
	if !errors.Is(err, backendErr) || allowed {
		t.Fatalf("membership failure = %t, %v; want fail closed", allowed, err)
	}
}
