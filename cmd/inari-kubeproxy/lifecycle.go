package main

import (
	"context"
	"errors"
	"time"

	"github.com/7K-Inari/inari-server/internal/kubeproxy"
)

type shutdownServer interface {
	Shutdown(context.Context) error
}

type closeMetrics interface {
	Close() error
}

// waitForKubeproxyShutdown stops admission and then bounds every listener,
// observable registration, and exporter shutdown with one shared context.
func waitForKubeproxyShutdown(
	ctx context.Context,
	srv, metricsServer shutdownServer,
	sessions *kubeproxy.SessionRegistry,
	proxyMetrics closeMetrics,
	metricsShutdown func(context.Context) error,
	errCh <-chan error,
	timeout time.Duration,
) error {
	var serveErr error
	select {
	case serveErr = <-errCh:
	case <-ctx.Done():
	}
	if sessions != nil {
		sessions.CloseAll("shutdown")
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var errs []error
	if serveErr != nil {
		errs = append(errs, serveErr)
	}
	if srv != nil {
		if err := srv.Shutdown(shutdownCtx); err != nil {
			errs = append(errs, err)
		}
	}
	if metricsServer != nil {
		if err := metricsServer.Shutdown(shutdownCtx); err != nil {
			errs = append(errs, err)
		}
	}
	if proxyMetrics != nil {
		if err := proxyMetrics.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if metricsShutdown != nil {
		if err := metricsShutdown(shutdownCtx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
