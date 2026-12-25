package agentfleet

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"testing"
	"time"
)

func TestDirectedProcessRejectsMissingBinary(t *testing.T) {
	if _, err := StartDirectedProcess(context.Background(), "/definitely/missing/agentfleet-binary"); err == nil {
		t.Fatal("missing process binary passed")
	}
}

func TestDirectedProcessStopsOnlyOwnedChild(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	process, err := StartDirectedProcess(context.Background(), sleep, "30")
	if err != nil {
		t.Fatal(err)
	}
	process.grace = 10 * time.Millisecond
	if err := process.Stop(context.Background()); err != nil && !errors.Is(err, context.Canceled) {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("stop owned child: %v", err)
		}
	}
	if process.Alive() {
		t.Fatal("owned child remained alive after stop")
	}
}

func TestDirectedProcessPreservesEarlyExitResult(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	process, err := StartDirectedProcess(context.Background(), sleep, "0.01")
	if err != nil {
		t.Fatal(err)
	}
	if err := process.Wait(context.Background()); err != nil {
		t.Fatalf("short child failed: %v", err)
	}
	if process.Alive() {
		t.Fatal("short child remained alive")
	}
}

func TestStopOwnedDirectedProcessPreservesCrashExit(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	process, err := StartDirectedProcess(context.Background(), shell, "-c", "exit 3")
	if err != nil {
		t.Fatal(err)
	}
	if err := process.Wait(context.Background()); err == nil {
		t.Fatal("crash fixture unexpectedly succeeded")
	}
	if err := stopOwnedDirectedProcess(context.Background(), process); err == nil {
		t.Fatal("already-crashed child exit was hidden")
	}
}

func TestDirectedProcessReadinessHonorsTimeoutAndExit(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	process, err := StartDirectedProcess(context.Background(), sleep, "30")
	if err != nil {
		t.Fatal(err)
	}
	process.grace = 10 * time.Millisecond
	defer func() { _ = process.Stop(context.Background()) }()
	if err := waitDirectedTCP(context.Background(), process, "127.0.0.1:1", 50*time.Millisecond); err == nil {
		t.Fatal("unopened listener passed readiness")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close test listener: %v", err)
		}
	}()
	if err := waitDirectedTCP(context.Background(), process, listener.Addr().String(), time.Second); err != nil {
		t.Fatalf("open listener rejected: %v", err)
	}
}
