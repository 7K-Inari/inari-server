package authn

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestValidateAccessTokenLifetime(t *testing.T) {
	now := time.Now()
	for _, tt := range []struct {
		name string
		iat  *jwt.NumericDate
		exp  *jwt.NumericDate
		ok   bool
	}{
		{name: "300 seconds", iat: jwt.NewNumericDate(now), exp: jwt.NewNumericDate(now.Add(300 * time.Second)), ok: true},
		{name: "301 seconds", iat: jwt.NewNumericDate(now), exp: jwt.NewNumericDate(now.Add(301 * time.Second))},
		{name: "zero", iat: jwt.NewNumericDate(now), exp: jwt.NewNumericDate(now)},
		{name: "negative", iat: jwt.NewNumericDate(now), exp: jwt.NewNumericDate(now.Add(-time.Second))},
		{name: "missing iat", exp: jwt.NewNumericDate(now.Add(time.Minute))},
		{name: "missing exp", iat: jwt.NewNumericDate(now)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			claims := Claims{RegisteredClaims: jwt.RegisteredClaims{IssuedAt: tt.iat, ExpiresAt: tt.exp}}
			err := validateAccessTokenLifetime(claims)
			if tt.ok && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tt.ok && err == nil {
				t.Fatal("expected lifetime error")
			}
		})
	}
}
