package audit

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func validExternalEvent() ExternalEvent {
	return ExternalEvent{
		ClientID: "audit-client", EventID: "event-1", OrgID: "org:1", Actor: "user-1",
		Action: "support.example", ObjectType: "tenant", ObjectID: "org:1",
		Payload: json.RawMessage(`{"old":1,"new":2}`),
	}
}

func TestValidateExternalEvent(t *testing.T) {
	if err := ValidateExternalEvent(validExternalEvent()); err != nil {
		t.Fatalf("valid event rejected: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*ExternalEvent)
	}{
		{name: "event identity", mutate: func(e *ExternalEvent) { e.EventID = "contains spaces" }},
		{name: "action", mutate: func(e *ExternalEvent) { e.Action = "Support.Example" }},
		{name: "actor", mutate: func(e *ExternalEvent) { e.Actor = " " }},
		{name: "object", mutate: func(e *ExternalEvent) { e.ObjectID = "\n" }},
		{name: "payload size", mutate: func(e *ExternalEvent) {
			e.Payload = json.RawMessage(`{"value":"` + strings.Repeat("x", maxExternalPayloadBytes) + `"}`)
		}},
		{name: "payload must be object", mutate: func(e *ExternalEvent) {
			e.Payload = json.RawMessage(`[1,2,3]`)
		}},
		{name: "payload cannot be whitespace", mutate: func(e *ExternalEvent) {
			e.Payload = json.RawMessage(` `)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			event := validExternalEvent()
			tc.mutate(&event)
			if err := ValidateExternalEvent(event); !errors.Is(err, ErrInvalidExternalEvent) {
				t.Fatalf("error = %v, want ErrInvalidExternalEvent", err)
			}
		})
	}
}
