package config

import (
	"reflect"
	"testing"
)

func TestAuditServiceIdentityConfig(t *testing.T) {
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	field := func() reflect.Value {
		return reflect.ValueOf(cfg).Elem().FieldByName("AuditServiceIdentities")
	}
	if !field().IsValid() {
		t.Fatal("AuditServiceIdentities is not exposed by the loaded configuration")
	}
	if field().Len() != 0 {
		t.Fatalf("audit service identities must default to empty: %#v", field().Interface())
	}

	t.Setenv("INARI_AUDIT_SERVICE_IDENTITIES", "audit-a:subject-a, audit-b:subject-b")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if !field().IsValid() {
		t.Fatal("AuditServiceIdentities is not exposed by the loaded configuration")
	}
	identities, ok := field().Interface().(map[string]string)
	if !ok || identities["audit-a"] != "subject-a" || identities["audit-b"] != "subject-b" {
		t.Fatalf("audit identities = %#v", field().Interface())
	}
}

func TestInvalidAuditServiceIdentityConfig(t *testing.T) {
	t.Setenv("INARI_AUDIT_SERVICE_IDENTITIES", "audit-without-subject")
	if _, err := Load(); err == nil {
		t.Fatal("accepted malformed audit service identity")
	}
}
