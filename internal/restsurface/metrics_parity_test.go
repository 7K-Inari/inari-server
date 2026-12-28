package restsurface_test

import (
	"io"
	"log/slog"
	"testing"

	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/metrics"
	"github.com/7K-Inari/inari-server/internal/restsurface"
)

func TestTelemetryRouteParity(t *testing.T) {
	_, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	restsurface.Register(api, restsurface.Deps{})
	operations := 0
	for path, item := range api.OpenAPI().Paths {
		methods := map[string]bool{
			"GET": item.Get != nil, "POST": item.Post != nil, "PUT": item.Put != nil, "PATCH": item.Patch != nil,
			"DELETE": item.Delete != nil, "OPTIONS": item.Options != nil, "HEAD": item.Head != nil,
		}
		for method, registered := range methods {
			if !registered {
				continue
			}
			operations++
			if got := metrics.NormalizeRoute(path, path); got != path {
				t.Errorf("%s %s has no canonical telemetry classification: got %q", method, path, got)
			}
			if got := metrics.NormalizeMethod(method); got != method {
				t.Errorf("%s %s method normalized to %q", method, path, got)
			}
		}
	}
	if operations == 0 {
		t.Fatal("no Huma operations registered")
	}
}
