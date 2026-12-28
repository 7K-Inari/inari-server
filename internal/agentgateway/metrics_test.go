package agentgateway

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	agentv1 "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1"
	agentv1connect "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1/agentv1connect"
	"github.com/7K-Inari/inari-server/internal/types"
	"google.golang.org/protobuf/types/known/anypb"
)

type registrationObservation struct {
	operation string
	duration  time.Duration
	err       error
}

type streamObservation struct {
	duration time.Duration
	err      error
}

type recordingGatewayMetrics struct {
	registrations []registrationObservation
	streams       []streamObservation
}

func (*recordingGatewayMetrics) SessionEvent(context.Context, string, string)                   {}
func (*recordingGatewayMetrics) GlobalSessions(context.Context, int64, bool)                    {}
func (*recordingGatewayMetrics) LocalSessions(context.Context, int)                             {}
func (*recordingGatewayMetrics) OwnershipConvergence(context.Context, time.Duration, error)     {}
func (*recordingGatewayMetrics) SessionRenewal(context.Context, int, int, time.Duration, error) {}
func (*recordingGatewayMetrics) ListenerEvent(context.Context, string)                          {}
func (*recordingGatewayMetrics) CommandEvent(context.Context, string, string)                   {}
func (*recordingGatewayMetrics) CommandDuration(context.Context, string, string, time.Duration) {}
func (*recordingGatewayMetrics) CommandRoundtrip(context.Context, string, string, string, time.Duration) {
}
func (*recordingGatewayMetrics) CommandBatch(context.Context, int)                  {}
func (*recordingGatewayMetrics) Sync(context.Context, string, time.Duration, error) {}
func (m *recordingGatewayMetrics) Registration(_ context.Context, operation string, duration time.Duration, err error) {
	m.registrations = append(m.registrations, registrationObservation{operation: operation, duration: duration, err: err})
}
func (m *recordingGatewayMetrics) StreamEstablish(_ context.Context, duration time.Duration, err error) {
	m.streams = append(m.streams, streamObservation{duration: duration, err: err})
}

func invokeObservation(m Metrics, procedure string, next func(context.Context) error) error {
	handler := ObservationInterceptor(m)(func(ctx context.Context, _ connect.Spec, _ connect.ServerStream) error {
		return next(ctx)
	})
	return handler(context.Background(), connect.Spec{Procedure: procedure}, nil)
}

func TestObservationInterceptorRegistrationOperations(t *testing.T) {
	for _, tc := range []struct {
		name, procedure, operation string
		err                        error
	}{
		{name: "register", procedure: agentv1connect.RegistrationServiceRegisterClusterProcedure, operation: "register"},
		{name: "redeem", procedure: agentv1connect.AgentCredentialsServiceRedeemUserCredentialProcedure, operation: "redeem", err: connect.NewError(connect.CodeUnauthenticated, "raw token")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metrics := &recordingGatewayMetrics{}
			err := invokeObservation(metrics, tc.procedure, func(context.Context) error { return tc.err })
			if !errors.Is(err, tc.err) {
				t.Fatalf("returned error = %v, want %v", err, tc.err)
			}
			if len(metrics.registrations) != 1 {
				t.Fatalf("registration observations = %d, want 1", len(metrics.registrations))
			}
			got := metrics.registrations[0]
			if got.operation != tc.operation || !errors.Is(got.err, tc.err) || got.duration < 0 {
				t.Errorf("registration observation = %+v", got)
			}
		})
	}
}

func TestObservationInterceptorStreamOutcomes(t *testing.T) {
	t.Run("authentication failure", func(t *testing.T) {
		metrics := &recordingGatewayMetrics{}
		called := false
		handler := ObservationInterceptor(metrics)(AuthInterceptor(nil)(func(context.Context, connect.Spec, connect.ServerStream) error {
			called = true
			return nil
		}))
		err := handler(context.Background(), connect.Spec{Procedure: agentv1connect.EventStreamServiceConnectProcedure}, nil)
		if connect.CodeOf(err) != connect.CodeUnauthenticated || called {
			t.Fatalf("auth error = %v, handler called = %v", err, called)
		}
		if len(metrics.streams) != 1 || connect.CodeOf(metrics.streams[0].err) != connect.CodeUnauthenticated {
			t.Fatalf("stream observations = %+v", metrics.streams)
		}
	})
	t.Run("pre-handshake EOF", func(t *testing.T) {
		metrics := &recordingGatewayMetrics{}
		if err := invokeObservation(metrics, agentv1connect.EventStreamServiceConnectProcedure, func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if len(metrics.streams) != 1 || !errors.Is(metrics.streams[0].err, errStreamNotEstablished) {
			t.Fatalf("pre-handshake observations = %+v", metrics.streams)
		}
	})
	t.Run("success once ignores later failure", func(t *testing.T) {
		metrics := &recordingGatewayMetrics{}
		later := errors.New("post-establishment failure")
		err := invokeObservation(metrics, agentv1connect.EventStreamServiceConnectProcedure, func(ctx context.Context) error {
			markStreamEstablished(ctx)
			markStreamEstablished(ctx)
			return later
		})
		if !errors.Is(err, later) {
			t.Fatal(err)
		}
		if len(metrics.streams) != 1 || metrics.streams[0].err != nil {
			t.Fatalf("established observations = %+v", metrics.streams)
		}
	})
}

type signalingGatewayMetrics struct {
	recordingGatewayMetrics
	established chan struct{}
	once        sync.Once
}

func (m *signalingGatewayMetrics) StreamEstablish(ctx context.Context, duration time.Duration, err error) {
	m.recordingGatewayMetrics.StreamEstablish(ctx, duration, err)
	m.once.Do(func() { close(m.established) })
}

type handshakeResponseStream struct {
	request *agentv1.ConnectRequest
	reads   int
	sendErr error
	block   <-chan struct{}
}

func (s *handshakeResponseStream) Receive() (*agentv1.ConnectRequest, error) {
	s.reads++
	if s.reads == 1 {
		return s.request, nil
	}
	if s.block != nil {
		<-s.block
	}
	return nil, io.EOF
}

func (s *handshakeResponseStream) Send(*agentv1.ConnectResponse) error {
	return s.sendErr
}

func TestStreamEstablishmentEndsAtHandshakeResponse(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sendErr error
	}{
		{name: "response sent"},
		{name: "response send fails", sendErr: errors.New("send failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metrics := &recordingGatewayMetrics{}
			handshake := &agentv1.HandshakeRequest{ContractVersion: "inari.agent.v1"}
			payload, err := anypb.New(handshake)
			if err != nil {
				t.Fatal(err)
			}
			stream := &handshakeResponseStream{
				request: &agentv1.ConnectRequest{Event: &agentv1.Event{Type: "inari.agent.handshake.v1", Payload: payload}},
				sendErr: tc.sendErr,
			}
			gateway := &Gateway{
				cfg:   Config{PingInterval: time.Hour, CommandPollInterval: time.Hour, CommandRetryAfter: time.Hour},
				queue: &fakeQueue{}, metrics: metrics,
			}
			session := gateway.newSession(&types.Cluster{ID: "cluster:test", OrgID: "org:test"})
			err = invokeObservation(metrics, agentv1connect.EventStreamServiceConnectProcedure, func(ctx context.Context) error {
				return session.run(ctx, stream)
			})
			if !errors.Is(err, tc.sendErr) {
				t.Fatalf("run error = %v, want %v", err, tc.sendErr)
			}
			if len(metrics.streams) != 1 {
				t.Fatalf("stream observations = %d, want 1", len(metrics.streams))
			}
			if tc.sendErr == nil && metrics.streams[0].err != nil {
				t.Errorf("successful handshake observation error = %v", metrics.streams[0].err)
			}
			if tc.sendErr != nil && !errors.Is(metrics.streams[0].err, tc.sendErr) {
				t.Errorf("failed handshake observation error = %v, want %v", metrics.streams[0].err, tc.sendErr)
			}
		})
	}
}

func TestStreamEstablishmentObservedBeforeLongLivedRPCEndsQA(t *testing.T) {
	metrics := &signalingGatewayMetrics{established: make(chan struct{})}
	handshake := &agentv1.HandshakeRequest{ContractVersion: "inari.agent.v1"}
	payload, err := anypb.New(handshake)
	if err != nil {
		t.Fatal(err)
	}
	block := make(chan struct{})
	stream := &handshakeResponseStream{
		request: &agentv1.ConnectRequest{Event: &agentv1.Event{Type: "inari.agent.handshake.v1", Payload: payload}},
		block:   block,
	}
	gateway := &Gateway{
		cfg:   Config{PingInterval: time.Hour, CommandPollInterval: time.Hour, CommandRetryAfter: time.Hour},
		queue: &fakeQueue{}, metrics: metrics,
	}
	session := gateway.newSession(&types.Cluster{ID: "cluster:test", OrgID: "org:test"})
	done := make(chan error, 1)
	go func() {
		done <- invokeObservation(metrics, agentv1connect.EventStreamServiceConnectProcedure, func(ctx context.Context) error {
			return session.run(ctx, stream)
		})
	}()

	select {
	case <-metrics.established:
	case <-time.After(time.Second):
		t.Fatal("stream establishment was not observed while the RPC remained open")
	}
	select {
	case err := <-done:
		t.Fatalf("RPC ended before the test released it: %v", err)
	default:
	}
	if len(metrics.streams) != 1 || metrics.streams[0].err != nil {
		t.Fatalf("established observations before RPC completion = %+v, want one success", metrics.streams)
	}
	close(block)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run after establishment: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("RPC did not finish after releasing the receive path")
	}
	if len(metrics.streams) != 1 {
		t.Fatalf("stream observations after RPC completion = %d, want exactly one", len(metrics.streams))
	}
}
