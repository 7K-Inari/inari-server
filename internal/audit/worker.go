package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand"
	"regexp"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/7K-Inari/inari-server/internal/db"
)

const maxDeliveryErrorLength = 8192

var handlerNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// NamedHandler pairs a Handler with its stable delivery and metrics name.
type NamedHandler struct {
	name string
	Handler
}

// Named wraps h under a stable name validated by NewWorker.
func Named(name string, h Handler) NamedHandler { return NamedHandler{name: name, Handler: h} }

// Name returns the handler's durable delivery name.
func (n NamedHandler) Name() string { return n.name }

func (n NamedHandler) handles(eventType string) bool {
	for _, candidate := range n.EventTypes() {
		if candidate == eventType {
			return true
		}
	}
	return false
}

// WorkerOption customizes a PostgreSQL Worker.
type WorkerOption func(*Worker)

// WithWorkerBatch bounds one provisioning or claim transaction.
func WithWorkerBatch(batch int) WorkerOption { return func(w *Worker) { w.batch = batch } }

// WithWorkerLease sets the claim lease duration.
func WithWorkerLease(lease time.Duration) WorkerOption { return func(w *Worker) { w.lease = lease } }

// WithWorkerPollInterval sets the bounded fallback polling interval.
func WithWorkerPollInterval(interval time.Duration) WorkerOption {
	return func(w *Worker) { w.interval = interval }
}

// WithJitterSource replaces the random source, primarily for deterministic tests.
func WithJitterSource(source func() float64) WorkerOption {
	return func(w *Worker) { w.jitter = source }
}

// WithWorkerMetrics installs the module-local metrics sink.
func WithWorkerMetrics(metrics Metrics) WorkerOption { return func(w *Worker) { w.metrics = metrics } }

// WithWorkerRetryBounds clamps the existing exponential retry schedule.
func WithWorkerRetryBounds(minimum, maximum time.Duration) WorkerOption {
	return func(w *Worker) {
		w.retryMin = minimum
		w.retryMax = maximum
	}
}

// WithWorkerListener controls the optional LISTEN/NOTIFY wakeup optimization.
func WithWorkerListener(enabled bool) WorkerOption {
	return func(w *Worker) { w.listenerEnabled = enabled }
}

// WithBeforeOutcome installs a fault-injection hook used by crash-recovery tests.
// Returning an error abandons the claim without recording an outcome.
func WithBeforeOutcome(hook func(Claim) error) WorkerOption {
	return func(w *Worker) { w.beforeOutcome = hook }
}

// Worker dispatches outbox events through per-handler PostgreSQL delivery rows.
type Worker struct {
	database        *db.DB
	store           *DeliveryStore
	interval        time.Duration
	batch           int
	lease           time.Duration
	instance        string
	handlers        []NamedHandler
	retryMin        time.Duration
	retryMax        time.Duration
	metrics         Metrics
	jitter          func() float64
	beforeOutcome   func(Claim) error
	listenerEnabled bool
	wake            map[string]chan struct{}
}

// NewWorker constructs and backfills a PostgreSQL worker. It is not connected to a broker.
func NewWorker(ctx context.Context, database *db.DB, interval time.Duration, handlers []NamedHandler, opts ...WorkerOption) (*Worker, error) {
	if database == nil {
		return nil, fmt.Errorf("outbox: database is required")
	}
	w := &Worker{
		database:        database,
		interval:        interval,
		batch:           32,
		lease:           30 * time.Second,
		instance:        uuid.NewString(),
		handlers:        handlers,
		retryMin:        time.Second,
		retryMax:        30 * time.Second,
		metrics:         noopMetrics{},
		jitter:          rand.Float64,
		listenerEnabled: true,
		wake:            map[string]chan struct{}{},
	}
	for _, opt := range opts {
		opt(w)
	}
	w.store = NewDeliveryStore(database)
	if w.interval <= 0 {
		w.interval = time.Second
	}
	if w.batch <= 0 || w.lease <= 0 || w.jitter == nil || w.retryMin <= 0 || w.retryMax < w.retryMin {
		return nil, fmt.Errorf("outbox: batch, lease, retry bounds and jitter source must be valid")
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
		w.wake[handler.Name()] = make(chan struct{}, 1)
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
	renewalInterval := w.lease / 3
	if renewalInterval <= 0 {
		renewalInterval = time.Millisecond
	}
	// Preserve one batch schedule across claims. Resetting this deadline after
	// every fast handler can let cumulative processing expire the unhandled suffix.
	nextRenewal := time.Now().Add(renewalInterval)
	for index, claim := range claims {
		if claim.Recovered {
			w.metrics.RecordRetry(ctx, handler.Name(), RetryClaimExpired)
		}
		// Claims are executed serially, so renew the whole still-outstanding
		// suffix. Otherwise a slow first handler can expire a later claim in
		// the same live batch before that handler even starts.
		if err := w.handleClaim(ctx, handler, claim, claims[index:], &nextRenewal); err != nil {
			return processed, err
		}
		processed++
	}
	if snapshot, err := w.store.Snapshot(ctx, handler.Name()); err == nil {
		w.metrics.RecordBacklog(ctx, handler.Name(), snapshot)
	}
	return processed, nil
}

func (w *Worker) handleClaim(ctx context.Context, handler NamedHandler, claim Claim, outstanding []Claim, nextRenewal *time.Time) error {
	started := time.Now()
	renewalInterval := w.lease / 3
	if renewalInterval <= 0 {
		renewalInterval = time.Millisecond
	}
	handlerCtx, cancel := context.WithCancel(ctx)
	renewalLost := make(chan error, 1)
	renewalDone := make(chan struct{})
	go func() {
		defer close(renewalDone)
		timer := time.NewTimer(time.Until(*nextRenewal))
		defer timer.Stop()
		for {
			select {
			case <-handlerCtx.Done():
				return
			case <-timer.C:
				renewed, err := w.store.Renew(handlerCtx, outstanding, w.lease)
				if err == nil {
					for _, candidate := range outstanding {
						if !renewed[candidate.Token] {
							err = fmt.Errorf("claim %s/%d is no longer owned", candidate.HandlerName, candidate.Event.ID)
							break
						}
					}
				}
				if err != nil {
					if handlerCtx.Err() != nil {
						return
					}
					select {
					case renewalLost <- err:
					default:
					}
					cancel()
					return
				}
				*nextRenewal = time.Now().Add(renewalInterval)
				timer.Reset(time.Until(*nextRenewal))
			}
		}
	}()
	defer func() {
		cancel()
		<-renewalDone
	}()

	handlerErr := handler.Handle(handlerCtx, &claim.Event)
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
			nextAttempt = time.Now().Add(w.retryDelay(claim.Attempts))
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

// Run starts per-handler workers and one optional notification listener until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	if w.listenerEnabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.listenLoop(ctx)
		}()
	}
	for _, handler := range w.handlers {
		handler := handler
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.runHandler(ctx, handler)
		}()
	}
	wg.Wait()
}

func (w *Worker) runHandler(ctx context.Context, handler NamedHandler) {
	for ctx.Err() == nil {
		if _, err := w.deliverHandler(ctx, handler); err != nil && ctx.Err() == nil {
			slog.Warn("outbox: worker pass failed", "handler", handler.Name(), "error", err)
		}
		timer := time.NewTimer(w.interval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-w.wake[handler.Name()]:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
	}
}

func (w *Worker) listenLoop(ctx context.Context) {
	for ctx.Err() == nil {
		connection, err := w.database.Pool.Acquire(ctx)
		if err != nil {
			w.metrics.RecordListener(ctx, "error")
			if !sleepWorker(ctx, time.Second) {
				return
			}
			continue
		}
		_, err = connection.Exec(ctx, `LISTEN `+db.OutboxEventsChannel)
		if err == nil {
			w.metrics.RecordListener(ctx, "connected")
			w.wakeAll()
			for ctx.Err() == nil {
				notification, waitErr := connection.Conn().WaitForNotification(ctx)
				if waitErr != nil {
					break
				}
				var hint struct {
					EventID   int64  `json:"eventId"`
					EventType string `json:"eventType"`
				}
				if json.Unmarshal([]byte(notification.Payload), &hint) != nil || hint.EventID <= 0 || hint.EventType == "" {
					w.metrics.RecordListener(ctx, "invalid")
					continue
				}
				for _, handler := range w.handlers {
					if handler.handles(hint.EventType) {
						w.signal(handler.Name())
					}
				}
			}
		}
		if ctx.Err() == nil {
			w.metrics.RecordListener(ctx, "error")
		}
		connection.Release()
		if ctx.Err() == nil && !sleepWorker(ctx, time.Second) {
			return
		}
	}
}

func (w *Worker) signal(handler string) {
	select {
	case w.wake[handler] <- struct{}{}:
	default:
	}
}

func (w *Worker) wakeAll() {
	for _, handler := range w.handlers {
		w.signal(handler.Name())
	}
}

func sleepWorker(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func truncateDeliveryError(message string) string {
	runes := []rune(message)
	if len(runes) <= maxDeliveryErrorLength {
		return message
	}
	return string(runes[:maxDeliveryErrorLength])
}
