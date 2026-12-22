package main

import (
	"context"
	"fmt"
)

type realmSecurityValidator interface {
	ValidateRealmSecurity(context.Context, int) error
}

type realmSecurityGate struct {
	validator realmSecurityValidator
	enabled   bool
	expected  int
}

func (g *realmSecurityGate) Validate(ctx context.Context) error {
	if !g.enabled {
		return nil
	}
	if g.validator == nil {
		return fmt.Errorf("keycloak: realm security validator is not configured")
	}
	return g.validator.ValidateRealmSecurity(ctx, g.expected)
}

func (g *realmSecurityGate) Ping(ctx context.Context) error {
	return g.Validate(ctx)
}
