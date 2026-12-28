package main

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/kubeproxy"
)

type recordingShutdownServer struct {
	name  string
	order *[]string
	err   error
	block bool
}

func (s recordingShutdownServer) Shutdown(ctx context.Context) error {
	*s.order = append(*s.order, s.name)
	if s.block {
		<-ctx.Done()
		return ctx.Err()
	}
	return s.err
}

type recordingCloseMetrics struct {
	order *[]string
	err   error
}

func (m recordingCloseMetrics) Close() error {
	*m.order = append(*m.order, "observable-close")
	return m.err
}

func TestWaitForKubeproxyShutdownJoinsErrorsInOrder(t *testing.T) {
	serveErr := errors.New("application listener")
	applicationErr := errors.New("application shutdown")
	metricsErr := errors.New("metrics shutdown")
	observableErr := errors.New("observable close")
	providerErr := errors.New("provider shutdown")
	errCh := make(chan error, 1)
	errCh <- serveErr
	var order []string
	providerShutdown := func(context.Context) error {
		order = append(order, "provider")
		return providerErr
	}
	err := waitForKubeproxyShutdown(
		context.Background(),
		recordingShutdownServer{name: "application", order: &order, err: applicationErr},
		recordingShutdownServer{name: "metrics", order: &order, err: metricsErr},
		kubeproxy.NewSessionRegistry(),
		recordingCloseMetrics{order: &order, err: observableErr},
		providerShutdown,
		errCh,
		time.Second,
	)
	for _, expected := range []error{serveErr, applicationErr, metricsErr, observableErr, providerErr} {
		if !errors.Is(err, expected) {
			t.Errorf("shutdown error %v does not include %v", err, expected)
		}
	}
	wantOrder := []string{"application", "metrics", "observable-close", "provider"}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Errorf("shutdown order = %v, want %v", order, wantOrder)
	}
}

func TestWaitForKubeproxyShutdownIsBoundedAndContinuesCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var order []string
	started := time.Now()
	err := waitForKubeproxyShutdown(
		ctx,
		recordingShutdownServer{name: "application", order: &order, block: true},
		recordingShutdownServer{name: "metrics", order: &order},
		kubeproxy.NewSessionRegistry(),
		recordingCloseMetrics{order: &order},
		func(context.Context) error {
			order = append(order, "provider")
			return nil
		},
		make(chan error),
		25*time.Millisecond,
	)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("bounded shutdown error = %v, want context deadline", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Errorf("bounded shutdown took %s", elapsed)
	}
	wantOrder := []string{"application", "metrics", "observable-close", "provider"}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Errorf("cleanup after timeout = %v, want every step %v", order, wantOrder)
	}
}
