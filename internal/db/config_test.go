package db

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDefaultPoolConfig(t *testing.T) {
	t.Parallel()
	tests := []struct {
		component Component
		max, min  int32
		listeners int32
		query     int32
	}{
		{ComponentServer, 20, 2, 2, 18},
		{ComponentKubeproxy, 8, 1, 0, 8},
		{ComponentMaintenance, 4, 0, 0, 4},
		{ComponentTool, 4, 0, 0, 4},
	}
	for _, tt := range tests {
		t.Run(string(tt.component), func(t *testing.T) {
			cfg := DefaultPoolConfig(tt.component)
			if cfg.MaxConns != tt.max || cfg.MinConns != tt.min {
				t.Fatalf("Max/Min = %d/%d, want %d/%d", cfg.MaxConns, cfg.MinConns, tt.max, tt.min)
			}
			if got := cfg.ListenerReservationCount(); got != tt.listeners {
				t.Fatalf("listeners = %d, want %d", got, tt.listeners)
			}
			if got := cfg.QueryCapacity(); got != tt.query {
				t.Fatalf("query capacity = %d, want %d", got, tt.query)
			}
			if cfg.MaxConnLifetime != 30*time.Minute || cfg.MaxConnLifetimeJitter != 5*time.Minute ||
				cfg.MaxConnIdleTime != 5*time.Minute || cfg.HealthCheckPeriod != 30*time.Second ||
				cfg.ConnectTimeout != 5*time.Second {
				t.Fatalf("timing defaults = %+v", cfg)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
		})
	}
}

func TestPoolConfigApplyTo(t *testing.T) {
	t.Parallel()
	cfg := DefaultPoolConfig(ComponentServer)
	pgxCfg, err := pgxpool.ParseConfig("postgres://inari:inari@localhost:5432/inari?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplyTo(pgxCfg); err != nil {
		t.Fatal(err)
	}
	if pgxCfg.MaxConns != 20 || pgxCfg.MinConns != 2 {
		t.Fatalf("pgx Max/Min = %d/%d", pgxCfg.MaxConns, pgxCfg.MinConns)
	}
	if pgxCfg.MaxConnLifetime != 30*time.Minute || pgxCfg.MaxConnLifetimeJitter != 5*time.Minute ||
		pgxCfg.MaxConnIdleTime != 5*time.Minute || pgxCfg.HealthCheckPeriod != 30*time.Second ||
		pgxCfg.ConnConfig.ConnectTimeout != 5*time.Second {
		t.Fatalf("pgx timings = %+v", pgxCfg)
	}
	if got := pgxCfg.ConnConfig.RuntimeParams["application_name"]; got != "inari-server" {
		t.Fatalf("application_name = %q", got)
	}
}

func TestPoolConfigValidateRejectsInvalidBudget(t *testing.T) {
	t.Parallel()
	valid := DefaultPoolConfig(ComponentServer)
	tests := []struct {
		name   string
		mutate func(*PoolConfig)
	}{
		{"unknown component", func(c *PoolConfig) { c.Component = "unknown" }},
		{"zero max", func(c *PoolConfig) { c.MaxConns = 0 }},
		{"negative min", func(c *PoolConfig) { c.MinConns = -1 }},
		{"min above max", func(c *PoolConfig) { c.MinConns = c.MaxConns + 1 }},
		{"listeners starve queries", func(c *PoolConfig) { c.MaxConns = 5 }},
		{"too many event listeners", func(c *PoolConfig) { c.EventDispatcherListeners = 2 }},
		{"too many agent listeners", func(c *PoolConfig) { c.AgentGatewayListeners = 2 }},
		{"negative listener", func(c *PoolConfig) { c.AgentGatewayListeners = -1 }},
		{"zero lifetime", func(c *PoolConfig) { c.MaxConnLifetime = 0 }},
		{"negative jitter", func(c *PoolConfig) { c.MaxConnLifetimeJitter = -1 }},
		{"jitter above lifetime", func(c *PoolConfig) { c.MaxConnLifetimeJitter = c.MaxConnLifetime + 1 }},
		{"zero idle", func(c *PoolConfig) { c.MaxConnIdleTime = 0 }},
		{"zero health", func(c *PoolConfig) { c.HealthCheckPeriod = 0 }},
		{"zero connect timeout", func(c *PoolConfig) { c.ConnectTimeout = 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := valid
			tt.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
	if err := valid.ApplyTo(nil); err == nil {
		t.Fatal("expected nil pgx config error")
	}
}

func TestDefaultDatabaseBudget(t *testing.T) {
	t.Parallel()
	budget := DefaultDatabaseBudget()
	got, err := budget.RequiredMaxConnections()
	if err != nil {
		t.Fatal(err)
	}
	if got != 68 {
		t.Fatalf("RequiredMaxConnections = %d, want 68 (52 + 16 headroom)", got)
	}
	budget.Headroom = 132
	got, err = budget.RequiredMaxConnections()
	if err != nil {
		t.Fatal(err)
	}
	if got != 184 {
		t.Fatalf("RequiredMaxConnections with 132 headroom = %d, want 184; configured 200 must pass", got)
	}
}

func TestConnectWithPoolConfigValidatesBeforeConnect(t *testing.T) {
	cfg := DefaultPoolConfig(ComponentServer)
	cfg.MaxConns = 2
	database, err := ConnectWithPoolConfig(context.Background(), "postgres://127.0.0.1:1/inari?sslmode=disable", cfg)
	if database != nil {
		database.Close()
		t.Fatal("invalid config returned a database")
	}
	if err == nil || !strings.Contains(err.Error(), "at least four query connections") {
		t.Fatalf("error = %v, want query-capacity validation", err)
	}
}

func TestConnectWithPoolConfigPingFailure(t *testing.T) {
	database, err := ConnectWithPoolConfig(context.Background(), "postgres://127.0.0.1:1/inari?sslmode=disable", DefaultPoolConfig(ComponentTool))
	if database != nil {
		database.Close()
		t.Fatal("failed ping returned a database")
	}
	if err == nil || !strings.Contains(err.Error(), "db: ping") {
		t.Fatalf("error = %v, want db: ping", err)
	}
}

func TestDatabaseBudgetRejectsMultiplicationOverflow(t *testing.T) {
	t.Parallel()
	budget := DefaultDatabaseBudget()
	budget.Server.MaxConns = math.MaxInt32
	budget.ServerReplicas = 2
	if got, err := budget.RequiredMaxConnections(); err == nil {
		t.Fatalf("RequiredMaxConnections() = %d, nil; multiplication overflow must be rejected", got)
	}
}

func TestDatabaseBudgetRejectsAdditionOverflow(t *testing.T) {
	t.Parallel()
	budget := DefaultDatabaseBudget()
	budget.Server.MaxConns = math.MaxInt32
	budget.ServerReplicas = 1
	budget.KubeproxyReplicas = 0
	budget.MaintenanceJobs = 0
	budget.Headroom = 1
	if got, err := budget.RequiredMaxConnections(); err == nil {
		t.Fatalf("RequiredMaxConnections() = %d, nil; addition overflow must be rejected", got)
	}
}

func TestDatabaseBudgetAcceptsMaxInt32Boundary(t *testing.T) {
	t.Parallel()
	budget := DefaultDatabaseBudget()
	budget.Server.MaxConns = math.MaxInt32
	budget.ServerReplicas = 1
	budget.KubeproxyReplicas = 0
	budget.MaintenanceJobs = 0
	budget.Headroom = 0
	got, err := budget.RequiredMaxConnections()
	if err != nil || got != math.MaxInt32 {
		t.Fatalf("RequiredMaxConnections() = %d, %v; want valid MaxInt32 boundary", got, err)
	}
}

func TestDatabaseBudgetRejectsNegativeValues(t *testing.T) {
	t.Parallel()
	for _, mutate := range []func(*DatabaseBudget){
		func(b *DatabaseBudget) { b.ServerReplicas = -1 },
		func(b *DatabaseBudget) { b.KubeproxyReplicas = -1 },
		func(b *DatabaseBudget) { b.MaintenanceJobs = -1 },
		func(b *DatabaseBudget) { b.Headroom = -1 },
		func(b *DatabaseBudget) { b.Server.MaxConns = 1 },
	} {
		budget := DefaultDatabaseBudget()
		mutate(&budget)
		if _, err := budget.RequiredMaxConnections(); err == nil {
			t.Fatal("expected budget validation error")
		}
	}
}
