package main

import (
	"context"
	"errors"
	"testing"
)

type recordingRealmSecurityValidator struct {
	calls    int
	expected int
	err      error
}

func (v *recordingRealmSecurityValidator) ValidateRealmSecurity(_ context.Context, expected int) error {
	v.calls++
	v.expected = expected
	return v.err
}

func TestRealmSecurityGate(t *testing.T) {
	validator := &recordingRealmSecurityValidator{}
	production := &realmSecurityGate{validator: validator, enabled: true, expected: 300}
	if err := production.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if validator.calls != 1 || validator.expected != 300 {
		t.Fatalf("validator calls/expected = %d/%d", validator.calls, validator.expected)
	}

	development := &realmSecurityGate{enabled: false}
	if err := development.Ping(context.Background()); err != nil || validator.calls != 1 {
		t.Fatalf("development invoked production validator: err=%v calls=%d", err, validator.calls)
	}

	validator.err = errors.New("client access token lifespan 301")
	if err := production.Ping(context.Background()); err == nil {
		t.Fatal("production realm security failure was accepted")
	}
	if err := (&realmSecurityGate{enabled: true, expected: 300}).Ping(context.Background()); err == nil {
		t.Fatal("missing production validator was accepted")
	}
}
