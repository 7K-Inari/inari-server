package iam

import "testing"

func TestNewClusterAccessApplicationRequiresDatabase(t *testing.T) {
	if _, err := NewClusterAccessApplication(nil, nil); err == nil {
		t.Fatal("nil database accepted")
	}
}
