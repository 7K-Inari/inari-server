package audit

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"time"

	"github.com/google/uuid"

	"github.com/7K-Inari/inari-server/internal/db"
)

const maxDeliveryErrorLength = 8192

// WorkerOption customizes a PostgreSQL Worker.
type WorkerOption func(*Worker)

// WithWorkerBatch bounds one provisioning or claim transaction.
func WithWorkerBatch(batch int) WorkerOption { return func(w *Worker) { w.batch = batch } }

// WithWorkerLease sets the claim lease duration.
func WithWorkerLease(lease time.Duration) WorkerOption { return func(w *Worker) { w.lease = lease } }

// WithJitterSource replaces the random source, primarily for deterministic tests.
func WithJitterSource(source func() float64) WorkerOption {
	return func(w *Worker) { w.jitter = source }
}

// WithWorkerMetrics installs the module-local metrics sink.
func WithWorkerMetrics(metrics Metrics) WorkerOption { return func(w *Worker) { w.metrics = metrics } }

// WithBeforeOutcome installs a fault-injection hook used by crash-recovery tests.
// Returning an error abandons the claim without recording an outcome.
func WithBeforeOutcome(hook func(Claim) error) WorkerOption {
	return func(w *Worker) { w.beforeOutcome = hook }
}

// Worker dispatches outbox events through per-handler PostgreSQL delivery rows.
type Worker struct {
	database      *db.DB
	store         *DeliveryStore
	interval      time.Duration
	batch         int
	lease         time.Duration
	instance      string
	handlers      []NamedHandler
	metrics       Metrics
	jitter        func() float64
	beforeOutcome func(Claim) error
}

// NewWorker constructs and backfills a PostgreSQL worker. It is not connected to a broker.
func NewWorker(ctx context.Context, database *db.DB, interval time.Duration, handlers []NamedHandler, opts ...WorkerOption) (*Worker, error) {
	if database == nil {
		return nil, fmt.Errorf("outbox: database is required")
	}
	w := &Worker{
		database: database,
		interval: interval,
		batch:    32,
		lease:    30 * time.Second,
		instance: uuid.NewString(),
		handlers: handlers,
		metrics:  noopMetrics{},
		jitter:   rand.Float64,
	}
	for _, opt := range opts {
		opt(w)
	}
	w.store = NewDeliveryStore(database)
	if w.interval <= 0 {
		w.interval = time.Second
	}
	if w.batch <= 0 || w.lease <= 0 || w.jitter == nil {
		return nil, fmt.Errorf("outbox: batch, lease and jitter source must be valid")
	}
	if w.metrics == nil {
		w.metrics = noopMetrics{}
	}
	seen := map[string]bool{}
	for _, handler := range handlers {
		if handler.Handler == nil || !handlerNameRE.MatchString(handler.Name()) || len(handler.EventTypes()) == 0 {
			return nil, fmt.Errorf("outbox: invalid handler %q", handler.Name())
		}
		if seen[handler.Name()] {
			return nil, fmt.Errorf("outbox: duplicate handler name %q", handler.Name())
		}
		seen[handler.Name()] = true
	}
	for _, handler := range handlers {
		if err := w.provision(ctx, handler); err != nil {
			return nil, err
		}
	}
	return w, nil
}

func (w *Worker) provision(ctx context.Context, handler NamedHandler) error {
	for {
		n, err := w.store.Provision(ctx, handler.Name(), handler.EventTypes(), w.batch)
		if err != nil {
			return err
		}
		if n < w.batch {
			return nil
		}
	}
}

// DeliverOnce synchronously provisions and claims one bounded batch per handler.
// Handler failures are recorded in outbox_deliveries; infrastructure errors stop the pass.
func (w *Worker) DeliverOnce(ctx context.Context) (int, error) {
	total := 0
	for _, handler := range w.handlers {
		n, err := w.deliverHandler(ctx, handler)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (w *Worker) deliverHandler(ctx context.Context, handler NamedHandler) (int, error) {
	if err := w.provision(ctx, handler); err != nil {
		return 0, err
	}
	claims, err := w.store.Claim(ctx, handler.Name(), w.instance, w.batch, w.lease)
	if err != nil {
		return 0, err
	}
	processed := 0
	for _, claim := range claims {
		if err := w.handleClaim(ctx, handler, claim); err != nil {
			return processed, err
		}
		processed++
	}
	if snapshot, err := w.store.Snapshot(ctx, handler.Name()); err == nil {
		w.metrics.RecordBacklog(ctx, handler.Name(), snapshot)
	}
	return processed, nil
}

func (w *Worker) handleClaim(ctx context.Context, handler NamedHandler, claim Claim) error {
	started := time.Now()
	handlerCtx, cancel := context.WithCancel(ctx)
	renewalLost := make(chan error, 1)
	renewalDone := make(chan struct{})
	go func() {
		defer close(renewalDone)
		interval := w.lease / 3
		if interval <= 0 {
			interval = time.Millisecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-handlerCtx.Done():
				return
			case <-ticker.C:
				renewed, err := w.store.Renew(handlerCtx, []Claim{claim}, w.lease)
				if err == nil && !renewed[claim.Token] {
					err = errors.New("claim is no longer owned")
				}
				if err != nil {
					select {
					case renewalLost <- err:
					default:
					}
					cancel()
					return
				}
			}
		}
	}()

	handlerErr := handler.Handle(handlerCtx, &claim.Event)
	cancel()
	<-renewalDone
	select {
	case err := <-renewalLost:
		return fmt.Errorf("outbox: renew %s/%d: %w", handler.Name(), claim.Event.ID, err)
	default:
	}
	if w.beforeOutcome != nil {
		if err := w.beforeOutcome(claim); err != nil {
			return err
		}
	}

	outcome := OutcomeDelivered
	lastError := ""
	nextAttempt := time.Now()
	if ctx.Err() != nil {
		outcome = OutcomeRetry
		lastError = "worker shutdown"
		w.metrics.RecordRetry(context.WithoutCancel(ctx), handler.Name(), RetryShutdown)
	} else if handlerErr != nil {
		lastError = truncateDeliveryError(handlerErr.Error())
		if IsPermanent(handlerErr) {
			outcome = OutcomeDeadLetter
		} else {
			outcome = OutcomeRetry
			nextAttempt = time.Now().Add(jitterBackoff(claim.Attempts, w.jitter))
			w.metrics.RecordRetry(context.WithoutCancel(ctx), handler.Name(), RetryHandlerError)
		}
	}
	outcomeCtx, cancelOutcome := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelOutcome()
	applied, err := w.store.Complete(outcomeCtx, claim, outcome, lastError, nextAttempt)
	if err != nil {
		return err
	}
	if !applied {
		w.metrics.RecordDelivery(context.WithoutCancel(ctx), handler.Name(), OutcomeLost, time.Since(started))
		return nil
	}
	w.metrics.RecordDelivery(context.WithoutCancel(ctx), handler.Name(), outcome, time.Since(started))
	return nil
}

func truncateDeliveryError(message string) string {
	runes := []rune(message)
	if len(runes) <= maxDeliveryErrorLength {
		return message
	}
	return string(runes[:maxDeliveryErrorLength])
}
