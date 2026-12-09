package tenancy

import (
	"context"
	"fmt"
	"testing"
)

func TestBrokeredIssuerURLValidationBeforeSideEffects(t *testing.T) {
	for _, raw := range []string{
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
			}
		})
	}
}
