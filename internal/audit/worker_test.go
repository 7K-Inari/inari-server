package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"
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
