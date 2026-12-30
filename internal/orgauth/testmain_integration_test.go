//go:build integration

package orgauth

import (
	"context"
	"os"
	"testing"

	"github.com/7K-Inari/inari-server/internal/testutil"
)

func TestMain(m *testing.M) {
	code := m.Run()
	testutil.TerminateShared(context.Background())
	os.Exit(code)
}
