package scaffold

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/types"
)

type recordingActivitySink struct {
	calls        int
	orgID        string
	actorSubject string
	actorClass   types.ActorClass
	operation    string
	err          error
}

func (s *recordingActivitySink) RecordMeaningfulRead(_ context.Context, orgID, actorSubject string, actorClass types.ActorClass, operation string) error {
	s.calls++
	s.orgID = orgID
	s.actorSubject = actorSubject
	s.actorClass = actorClass
	s.operation = operation
	return s.err
}

func TestTemplateActivityRecordingUsesApprovedOperationAndFailsOpen(t *testing.T) {
	sink := &recordingActivitySink{}
	var logs bytes.Buffer
	handler := (&SemanticHandler{activityLog: slog.New(slog.NewTextHandler(&logs, nil))}).WithActivitySink(sink)
	identity := &authn.Identity{Subject: "subject-a", ActorClass: types.ActorClassHuman}
	handler.recordActivity(context.Background(), &types.Organization{ID: "org:a"}, identity, "getSourceTemplate")
	if sink.calls != 1 || sink.operation != "getSourceTemplate" {
		t.Fatalf("activity calls=%d operation=%q, want one source-qualified template read", sink.calls, sink.operation)
	}
	if sink.orgID != "org:a" || sink.actorSubject != identity.Subject || sink.actorClass != types.ActorClassHuman {
		t.Fatalf("activity attribution org=%q subject=%q class=%q, want authenticated provenance", sink.orgID, sink.actorSubject, sink.actorClass)
	}
	sink.err = context.DeadlineExceeded
	handler.recordActivity(context.Background(), &types.Organization{ID: "org:a"}, identity, "listTemplates")
	if sink.calls != 2 {
		t.Fatalf("activity calls after sink failure = %d, want 2 without business failure", sink.calls)
	}
	if !strings.Contains(logs.String(), "adoption activity recording failed") || !strings.Contains(logs.String(), "listTemplates") {
		t.Fatalf("activity failure log = %q, want operation and recording failure", logs.String())
	}
}
