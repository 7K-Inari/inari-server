package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestPermanentClassification(t *testing.T) {
	base := errors.New("bad event")
	permanent := Permanent(base)
	if !errors.Is(permanent, base) {
		t.Fatal("Permanent must preserve the cause")
	}
	if !IsPermanent(permanent) {
		t.Fatal("explicit permanent error was not classified permanent")
	}
	if !IsPermanent(fmt.Errorf("wrapped: %w", permanent)) {
		t.Fatal("wrapped permanent error was not classified permanent")
	}
	if IsPermanent(nil) {
		t.Fatal("nil error must not be permanent")
	}
	for _, err := range []error{base, context.Canceled, context.DeadlineExceeded} {
		if IsPermanent(err) {
			t.Errorf("%v must remain transient", err)
		}
	}
}

func TestJSONErrorsArePermanent(t *testing.T) {
	var payload struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal([]byte(`{`), &payload); !IsPermanent(err) {
		t.Fatalf("syntax error %v must be permanent", err)
	}
	if err := json.Unmarshal([]byte(`{"count":"wrong"}`), &payload); !IsPermanent(err) {
		t.Fatalf("type error %v must be permanent", err)
	}
}

func TestWorkerBackoff(t *testing.T) {
	want := []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second, 30 * time.Second}
	for i, expected := range want {
		if got := workerBackoff(i + 1); got != expected {
			t.Errorf("attempt %d delay = %s, want %s", i+1, got, expected)
		}
	}
	if got := workerBackoff(0); got != time.Second {
		t.Errorf("zero attempt delay = %s, want 1s", got)
	}
	if got := jitterBackoff(3, func() float64 { return 0.5 }); got != 2500*time.Millisecond {
		t.Errorf("half-jitter delay = %s, want 2.5s", got)
	}
	if got := jitterBackoff(3, func() float64 { return 0 }); got != 0 {
		t.Errorf("zero-jitter delay = %s, want 0", got)
	}
	if got := jitterBackoff(3, func() float64 { return 1 }); got != 5*time.Second {
		t.Errorf("full-jitter delay = %s, want 5s", got)
	}
}

func TestWorkerRetryBoundsDefaults(t *testing.T) {
	w, err := NewWorker(context.Background(), &db.DB{}, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	for field, want := range map[string]time.Duration{"retryMin": time.Second, "retryMax": 30 * time.Second} {
		value := reflect.ValueOf(w).Elem().FieldByName(field)
		if !value.IsValid() {
			t.Errorf("Worker.%s is missing", field)
			continue
		}
		if got := time.Duration(value.Int()); got != want {
			t.Errorf("Worker.%s = %v, want %v", field, got, want)
		}
	}
}

func TestWorkerRetryBoundsClampExistingSchedule(t *testing.T) {
	w, err := NewWorker(context.Background(), &db.DB{}, time.Second, nil,
		WithWorkerRetryBounds(2*time.Second, 10*time.Second), WithJitterSource(func() float64 { return 1 }))
	if err != nil {
		t.Fatal(err)
	}
	for attempt, want := range []time.Duration{2 * time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 10 * time.Second, 10 * time.Second} {
		if got := w.retryDelay(attempt + 1); got != want {
			t.Errorf("attempt %d delay = %s, want %s", attempt+1, got, want)
		}
	}
	if _, err := NewWorker(context.Background(), &db.DB{}, time.Second, nil, WithWorkerRetryBounds(2*time.Second, time.Second)); err == nil {
		t.Fatal("minimum above maximum was accepted")
	}
}

func TestOutboxEventEnvelopeJSON(t *testing.T) {
	typeOfEvent := reflect.TypeOf(types.OutboxEvent{})
	for _, field := range []string{"PublishedAt", "Attempts"} {
		if _, ok := typeOfEvent.FieldByName(field); ok {
			t.Errorf("legacy relay struct field %s remains", field)
		}
	}
	published := time.Now()
	raw, err := json.Marshal(types.OutboxEvent{
		ID: 42, OrgID: "org:1", EventType: types.EventTenantCreated,
		Payload: json.RawMessage(`{"slug":"acme"}`), OccurredAt: published,
	})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"id", "orgId", "eventType", "payload", "occurredAt"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("stable field %q missing from %s", key, raw)
		}
	}
	for _, key := range []string{"publishedAt", "attempts"} {
		if _, ok := fields[key]; ok {
			t.Errorf("legacy relay field %q leaked into %s", key, raw)
		}
	}
}
