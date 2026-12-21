package auditapi

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
)

func TestAuditCursorRoundTripAndBinding(t *testing.T) {
	in := &listEventsInput{
		Action: "cluster.created", Actor: "user-1", ObjectType: "cluster",
		From: "2026-01-01T00:00:00Z", To: "2026-12-31T23:59:59Z", Limit: 1,
	}
	want := audit.EventCursor{
		CreatedAt: time.Date(2026, 6, 1, 0, 0, 0, 123456000, time.UTC),
		ID:        "00000000-0000-0000-0000-000000000001",
	}
	raw := encodeAuditCursor(in, "org:1", want)
	if again := encodeAuditCursor(in, "org:1", want); again != raw {
		t.Fatalf("cursor encoding is not deterministic: %q != %q", again, raw)
	}

	// Page size is deliberately not part of cursor identity.
	withDifferentLimit := *in
	withDifferentLimit.Limit = 500
	got, err := decodeAuditCursor(raw, &withDifferentLimit, "org:1")
	if err != nil {
		t.Fatalf("decode with changed limit: %v", err)
	}
	if got.ID != want.ID || !got.CreatedAt.Equal(want.CreatedAt) {
		t.Fatalf("decoded cursor = %+v, want %+v", got, want)
	}

	for _, mutate := range []func(*listEventsInput){
		func(in *listEventsInput) { in.Action = "cluster.deleted" },
		func(in *listEventsInput) { in.Actor = "user-2" },
		func(in *listEventsInput) { in.ObjectType = "instance" },
		func(in *listEventsInput) { in.From = "2026-02-01T00:00:00Z" },
		func(in *listEventsInput) { in.To = "2026-11-30T23:59:59Z" },
	} {
		changed := *in
		mutate(&changed)
		if _, err := decodeAuditCursor(raw, &changed, "org:1"); err == nil {
			t.Errorf("decode accepted changed query %+v", changed)
		}
	}
	if _, err := decodeAuditCursor(raw, in, "org:2"); err == nil {
		t.Error("decode accepted a different organization")
	}
}

func TestDecodeAuditCursorRejectsMalformedPayloads(t *testing.T) {
	in := &listEventsInput{}
	encode := func(payload any) string {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	valid := auditCursorPayload{
		Version: auditCursorVersion, OrgID: "org:1", Filter: auditFilterFingerprint(in),
		CreatedAt: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), ID: "00000000-0000-0000-0000-000000000001",
	}
	wrongVersion := valid
	wrongVersion.Version++
	wrongOrg := valid
	wrongOrg.OrgID = "org:2"
	wrongFilter := valid
	wrongFilter.Filter = "different"
	zeroTime := valid
	zeroTime.CreatedAt = time.Time{}
	badUUID := valid
	badUUID.ID = "not-a-uuid"

	for name, raw := range map[string]string{
		"base64":        "not-base64",
		"empty object":  encode(map[string]any{}),
		"array":         encode([]any{}),
		"wrong version": encode(wrongVersion),
		"wrong org":     encode(wrongOrg),
		"wrong filter":  encode(wrongFilter),
		"zero time":     encode(zeroTime),
		"bad uuid":      encode(badUUID),
		"unknown field": encode(map[string]any{"v": 1, "unexpected": true}),
		"trailing data": base64.RawURLEncoding.EncodeToString(append([]byte(`{"v":1}`), []byte(`{}`)...)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeAuditCursor(raw, in, "org:1"); err == nil {
				t.Fatalf("decode accepted %s", raw)
			}
		})
	}
}
