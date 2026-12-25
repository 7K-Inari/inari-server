package agentfleet

import (
	"strings"
	"testing"
	"time"
)

const testDeliveryClaim = "table public.outbox_deliveries: UPDATE: outbox_event_id:42 handler_name:'authz-tuple-writer' status:'claimed' attempts:1 claim_token:'11111111-1111-1111-1111-111111111111' leased_by:'victim one' leased_at:'2026-12-25 01:00:00+00' lease_expires_at:'2026-12-25 01:00:30+00' completed_at:null updated_at:'2026-12-25 01:00:00+00' last_error:''"

func TestDecodeDeliveryChangePreservesClaimRenewAndComplete(t *testing.T) {
	claim, ok, err := decodeDeliveryChange(RawChange{Sequence: 7, LSN: "0/100", XID: "900", Data: testDeliveryClaim}, nil)
	if err != nil || !ok {
		t.Fatalf("claim decode ok=%t err=%v", ok, err)
	}
	if claim.Kind != "claim" || claim.EventID != 42 || claim.Attempts != 1 || claim.ClaimToken != "11111111-1111-1111-1111-111111111111" || claim.LeasedBy != "victim one" {
		t.Fatalf("claim = %+v", claim)
	}
	if !claim.LeaseExpiresAt.Equal(time.Date(2026, 12, 25, 1, 0, 30, 0, time.UTC)) || claim.UpdatedAt.IsZero() {
		t.Fatalf("claim timestamps = %+v", claim)
	}

	renewRaw := strings.Replace(testDeliveryClaim, "lease_expires_at:'2026-12-25 01:00:30+00'", "lease_expires_at:'2026-12-25 01:00:45+00'", 1)
	renewRaw = strings.Replace(renewRaw, "updated_at:'2026-12-25 01:00:00+00'", "updated_at:'2026-12-25 01:00:10+00'", 1)
	renewRaw = strings.Replace(renewRaw, "victim one", "victim one", 1)
	renew, ok, err := decodeDeliveryChange(RawChange{Sequence: 8, LSN: "0/110", XID: "900", Data: renewRaw}, &claim)
	if err != nil || !ok || renew.Kind != "renew" || !renew.LeaseExpiresAt.Equal(time.Date(2026, 12, 25, 1, 0, 45, 0, time.UTC)) {
		t.Fatalf("renew = %+v ok=%t err=%v", renew, ok, err)
	}

	completeRaw := "table public.outbox_deliveries: UPDATE: outbox_event_id:42 handler_name:'authz-tuple-writer' status:'delivered' attempts:1 claim_token:NULL leased_by:NULL leased_at:NULL lease_expires_at:NULL completed_at:'2026-12-25 01:01:00.123456+00' updated_at:'2026-12-25 01:01:00.123456+00' last_error:''"
	complete, ok, err := decodeDeliveryChange(RawChange{Sequence: 9, LSN: "0/120", XID: "901", Data: completeRaw}, &renew)
	if err != nil || !ok || complete.Kind != "complete" || complete.Status != "delivered" || complete.CompletedAt.IsZero() {
		t.Fatalf("complete = %+v ok=%t err=%v", complete, ok, err)
	}
	if complete.ClaimToken != "" || complete.LeasedBy != "" || !complete.LeaseExpiresAt.IsZero() {
		t.Fatalf("complete retained cleared fields: %+v", complete)
	}
}

func TestDecodeDeliveryChangeAcceptsPostgresTypeAnnotations(t *testing.T) {
	raw := strings.NewReplacer(
		"outbox_event_id:", "outbox_event_id[bigint]:",
		"claim_token:", "claim_token[uuid]:",
		"leased_at:", "leased_at[timestamp with time zone]:",
		"lease_expires_at:", "lease_expires_at[timestamp with time zone]:",
		"updated_at:", "updated_at[timestamp with time zone]:",
	).Replace(testDeliveryClaim) + " next_attempt_at[timestamp with time zone]:'2026-12-25 01:00:00+00'"
	claim, ok, err := decodeDeliveryChange(RawChange{Data: raw}, nil)
	if err != nil || !ok || claim.Kind != "claim" || claim.LeasedAt.IsZero() || claim.LeaseExpiresAt.IsZero() {
		t.Fatalf("typed delivery claim = %+v ok=%t err=%v", claim, ok, err)
	}
}

func TestDecodeDeliveryChangeSkipsUnrelatedRecords(t *testing.T) {
	for _, raw := range []string{
		"BEGIN 900",
		"COMMIT 900",
		"table public.outbox: INSERT: id:42 event_type:'cluster.created'",
		"table public.outbox_deliveries: INSERT: outbox_event_id:42 status:'pending'",
	} {
		if _, ok, err := decodeDeliveryChange(RawChange{Data: raw}, nil); err != nil || ok {
			t.Fatalf("unrelated record %q ok=%t err=%v", raw, ok, err)
		}
	}
}

func TestDecodeDeliveryChangeRejectsMalformedEvidence(t *testing.T) {
	for _, raw := range []string{
		"table public.outbox_deliveries: UPDATE: status:'claimed'",
		"table public.outbox_deliveries: UPDATE: outbox_event_id:not-a-number status:'claimed'",
		"table public.outbox_deliveries: UPDATE: outbox_event_id:42 status:'claimed' leased_at:'not-a-time'",
	} {
		if _, ok, err := decodeDeliveryChange(RawChange{Data: raw}, nil); err == nil || !ok {
			t.Fatalf("malformed record %q ok=%t err=%v", raw, ok, err)
		}
	}
}
