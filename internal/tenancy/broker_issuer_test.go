package tenancy

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestBrokeredIssuerURLValidationBeforeSideEffects(t *testing.T) {
	for _, raw := range []string{
		"0",
		"https://",
		"https://idp.example.com:bad",
		"https://idp.example.com/\n",
	} {
		t.Run(fmt.Sprintf("create %q", raw), func(t *testing.T) {
			svc := NewService(nil, nil, nil, nil).WithIdentityProviderManager(stubBrokerManager{})
			in := validBrokerInput()
			in.IssuerURL = raw
			var err error
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Errorf("CreateBrokeredIdP reached downstream state and panicked: %v", recovered)
					}
				}()
				_, err = svc.CreateBrokeredIdP(context.Background(), "u1", "acme", in, "secret")
			}()
			if err == nil {
				t.Error("malformed absolute HTTPS issuer was accepted")
			} else if !errors.Is(err, ErrInvalidIssuerURL) {
				t.Errorf("issuer validation error = %v, want ErrInvalidIssuerURL", err)
			}
		})

		t.Run(fmt.Sprintf("update %q", raw), func(t *testing.T) {
			svc := NewService(nil, nil, nil, nil).WithIdentityProviderManager(stubBrokerManager{})
			in := validBrokerInput()
			in.IssuerURL = raw
			var err error
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Errorf("UpdateBrokeredIdP reached downstream state and panicked: %v", recovered)
					}
				}()
				err = svc.UpdateBrokeredIdP(context.Background(), "u1", "acme", in, "secret")
			}()
			if err == nil {
				t.Error("malformed absolute HTTPS issuer was accepted")
			} else if !errors.Is(err, ErrInvalidIssuerURL) {
				t.Errorf("issuer validation error = %v, want ErrInvalidIssuerURL", err)
			}
		})
	}
}

func TestValidateIssuerURL(t *testing.T) {
	for _, raw := range []string{
		"https://idp.example.com",
		"https://idp.example.com/realms/acme",
		"https://idp.example.com:8443/realms/acme",
		"https://idp.example.com:65535/realms/acme",
	} {
		t.Run(fmt.Sprintf("valid %q", raw), func(t *testing.T) {
			if err := validateIssuerURL(raw); err != nil {
				t.Errorf("valid absolute HTTPS issuer rejected: %v", err)
			}
		})
	}
	for _, raw := range []string{
		"",
		"0",
		"idp.example.com",
		"http://idp.example.com",
		"https://",
		"https://:443",
		"https://idp.example.com:bad",
		"https://idp.example.com:0",
		"https://idp.example.com:65536",
		"https://idp.example.com/%zz",
		"https://idp.example.com/\n",
	} {
		t.Run(fmt.Sprintf("invalid %q", raw), func(t *testing.T) {
			if err := validateIssuerURL(raw); !errors.Is(err, ErrInvalidIssuerURL) {
				t.Errorf("validateIssuerURL error = %v, want ErrInvalidIssuerURL", err)
			}
		})
	}
}
