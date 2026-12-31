package iam

import (
	"testing"
	"time"
)

func TestPostgresGlobalMaintenanceFenceValidatesConfiguration(t *testing.T) {
	if _, err := NewPostgresGlobalMaintenanceFence(nil); err == nil {
		t.Fatal("nil maintenance database accepted")
	}
	if _, err := NewPostgresGlobalMaintenanceFence(nil, time.Second); err == nil {
		t.Fatal("invalid maintenance configuration accepted")
	}
}
