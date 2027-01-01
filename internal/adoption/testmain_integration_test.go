//go:build integration

package adoption

import (
	"context"
	"os"
	"testing"

	"github.com/7K-Inari/inari-server/internal/testutil"
)

func TestMain(m *testing.M) {
	ctx := context.Background()
	scaleOwnedDatabase := os.Getenv("ADOPTION_SCALE_DATABASE_URL") != ""
	if !scaleOwnedDatabase {
		_, _ = testutil.SharedPostgres(ctx)
	}
	code := m.Run()
	if !scaleOwnedDatabase {
		_ = testutil.TerminateShared(ctx)
	}
	os.Exit(code)
}
