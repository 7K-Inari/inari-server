package agentfleet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

const directedProcessLogLimit = 64 << 10

type boundedProcessLog struct {
	mu        sync.Mutex
	raw       []byte
	truncated bool
}

func (b *boundedProcessLog) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remaining := directedProcessLogLimit - len(b.raw)
	if remaining <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		b.truncated = true
		p = p[:remaining]
	}
	b.raw = append(b.raw, p...)
	return len(p), nil
}

func (b *boundedProcessLog) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.raw)
}

type DirectedProcess struct {
	cmd      *exec.Cmd
	done     chan struct{}
	logs     *boundedProcessLog
	grace    time.Duration
	mu       sync.Mutex
	finished bool
	result   error
}

func StartDirectedProcess(ctx context.Context, name string, args ...string) (*DirectedProcess, error) {
	if name == "" {
		return nil, errors.New("agentfleet: directed process path is required")
	}
	command := exec.CommandContext(ctx, name, args...)
	logs := &boundedProcessLog{}
	command.Stdout, command.Stderr = logs, logs
	if err := command.Start(); err != nil {
		return nil, err
	}
	process := &DirectedProcess{cmd: command, done: make(chan struct{}), logs: logs, grace: 10 * time.Second}
	go func() {
		err := command.Wait()
		process.mu.Lock()
		process.result = err
		process.finished = true
		process.mu.Unlock()
		close(process.done)
	}()
	return process, nil
}

func (p *DirectedProcess) Alive() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.finished
}

func (p *DirectedProcess) Wait(ctx context.Context) error {
	select {
	case <-p.done:
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.result
	case <-ctx.Done():
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		<-p.done
		return ctx.Err()
	}
}

func (p *DirectedProcess) Stop(ctx context.Context) error {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return nil
	}
	if !p.Alive() {
		return p.Wait(ctx)
	}
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	grace := p.grace
	if grace <= 0 {
		grace = 10 * time.Second
	}
	waitCtx, cancel := context.WithTimeout(ctx, grace)
	defer cancel()
	select {
	case <-p.done:
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.result
	case <-waitCtx.Done():
		if err := p.cmd.Process.Kill(); err != nil {
			return err
		}
		return p.Wait(ctx)
	}
}

func (p *DirectedProcess) Log() string {
	if p == nil || p.logs == nil {
		return ""
	}
	return p.logs.String()
}

func waitDirectedTCP(ctx context.Context, process *DirectedProcess, address string, timeout time.Duration) error {
	if process == nil {
		return errors.New("agentfleet: directed process is required for readiness")
	}
	deadline := time.Now().Add(timeout)
	for {
		if !process.Alive() {
			return errors.New("agentfleet: directed process exited before readiness")
		}
		conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("agentfleet: directed listener %s was not ready: %w", address, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
