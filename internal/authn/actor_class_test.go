package authn

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/7K-Inari/inari-server/internal/types"
)

func TestActorClassificationRequiresInteractiveAuthentication(t *testing.T) {
	claims := Claims{RegisteredClaims: jwt.RegisteredClaims{Subject: "subject-1"}, SessionState: "session-1", AuthTime: jwt.NewNumericDate(time.Now())}
	if got := classifyActor(claims); got != types.ActorClassHuman {
		t.Fatalf("interactive actor class = %q, want human", got)
	}
	claims.AuthTime = nil
	if got := classifyActor(claims); got != types.ActorClassUnknown {
		t.Fatalf("identity without auth_time = %q, want unknown", got)
	}
	claims.ClusterID = "cluster-1"
	if got := classifyActor(claims); got != types.ActorClassMachine {
		t.Fatalf("cluster identity = %q, want machine", got)
	}
}
