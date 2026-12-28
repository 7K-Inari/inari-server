package agentgateway

import (
	"context"
	"errors"
	"sync"
	"time"

	"connectrpc.com/connect/v2"
	agentv1connect "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1/agentv1connect"
)

// Metrics is the module-local telemetry seam. Wave 4 registers these bounded
// operation/result measurements with the shared exporter; identifiers never
// become metric labels.
type Metrics interface {
	SessionEvent(ctx context.Context, operation, result string)
	GlobalSessions(ctx context.Context, count int64, valid bool)
	LocalSessions(ctx context.Context, count int)
	OwnershipConvergence(ctx context.Context, duration time.Duration, err error)
	SessionRenewal(ctx context.Context, renewed, lost int, duration time.Duration, err error)
	ListenerEvent(ctx context.Context, result string)
	CommandEvent(ctx context.Context, operation, result string)
	CommandDuration(ctx context.Context, operation, result string, duration time.Duration)
	CommandRoundtrip(ctx context.Context, operation, result, stage string, duration time.Duration)
	CommandBatch(ctx context.Context, size int)
	Sync(ctx context.Context, syncKind string, duration time.Duration, err error)
	Registration(ctx context.Context, operation string, duration time.Duration, err error)
	StreamEstablish(ctx context.Context, duration time.Duration, err error)
}

// WithMetrics attaches module-local telemetry without importing shared wiring.
func (g *Gateway) WithMetrics(m Metrics) *Gateway {
	if m != nil {
		g.metrics = m
	}
	return g
}

var errStreamNotEstablished = errors.New("stream ended before handshake establishment")

type observationStateKey struct{}

type observationState struct {
	ctx       context.Context
	metrics   Metrics
	operation string
	started   time.Time
	once      sync.Once
}

func (s *observationState) finish(err error, established bool) {
	s.once.Do(func() {
		duration := time.Since(s.started)
		if s.operation == "stream" {
			if !established && err == nil {
				err = errStreamNotEstablished
			}
			if established {
				err = nil
			}
			s.metrics.StreamEstablish(s.ctx, duration, err)
			return
		}
		s.metrics.Registration(s.ctx, s.operation, duration, err)
	})
}

func markStreamEstablished(ctx context.Context) {
	if state, ok := ctx.Value(observationStateKey{}).(*observationState); ok {
		state.finish(nil, true)
	}
}

// ObservationInterceptor observes registration and stream attempts before
// authentication so early rejections are included. Successful stream timing
// stops at the handshake-response marker, not when the long-lived RPC closes.
func ObservationInterceptor(m Metrics) connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) (returnErr error) {
			var operation string
			switch spec.Procedure {
			case agentv1connect.RegistrationServiceRegisterClusterProcedure:
				operation = "register"
			case agentv1connect.AgentCredentialsServiceRedeemUserCredentialProcedure:
				operation = "redeem"
			case agentv1connect.EventStreamServiceConnectProcedure:
				operation = "stream"
			default:
				return next(ctx, spec, stream)
			}
			if m == nil {
				return next(ctx, spec, stream)
			}
			state := &observationState{
				ctx: context.WithoutCancel(ctx), metrics: m, operation: operation, started: time.Now(),
			}
			ctx = context.WithValue(ctx, observationStateKey{}, state)
			defer func() {
				if recovered := recover(); recovered != nil {
					state.finish(connect.NewError(connect.CodeInternal, "internal"), false)
					panic(recovered)
				}
				state.finish(returnErr, false)
			}()
			return next(ctx, spec, stream)
		}
	}
}

func (g *Gateway) sessionEvent(ctx context.Context, operation, result string) {
	if g.metrics != nil {
		g.metrics.SessionEvent(ctx, operation, result)
	}
}

func (g *Gateway) globalSessions(ctx context.Context, count int64, valid bool) {
	if g.metrics != nil {
		g.metrics.GlobalSessions(ctx, count, valid)
	}
}

func (g *Gateway) localSessions(ctx context.Context, count int) {
	if g.metrics != nil {
		g.metrics.LocalSessions(ctx, count)
	}
}

func (g *Gateway) ownershipConvergence(ctx context.Context, duration time.Duration, err error) {
	if g.metrics != nil {
		g.metrics.OwnershipConvergence(ctx, duration, err)
	}
}

func (g *Gateway) listenerEvent(ctx context.Context, result string) {
	if g.metrics != nil {
		g.metrics.ListenerEvent(ctx, result)
	}
}

func (g *Gateway) commandEvent(ctx context.Context, operation, result string) {
	if g.metrics != nil {
		g.metrics.CommandEvent(ctx, operation, result)
	}
}

func (g *Gateway) commandDuration(ctx context.Context, operation, result string, duration time.Duration) {
	if g.metrics != nil {
		g.metrics.CommandDuration(ctx, operation, result, duration)
	}
}

func (g *Gateway) commandRoundtrip(ctx context.Context, operation, result, stage string, duration time.Duration) {
	if g.metrics != nil {
		g.metrics.CommandRoundtrip(ctx, operation, result, stage, duration)
	}
}

func (g *Gateway) commandBatch(ctx context.Context, size int) {
	if g.metrics != nil {
		g.metrics.CommandBatch(ctx, size)
	}
}

func (g *Gateway) gatewaySync(ctx context.Context, syncKind string, duration time.Duration, err error) {
	if g.metrics != nil {
		g.metrics.Sync(ctx, syncKind, duration, err)
	}
}
