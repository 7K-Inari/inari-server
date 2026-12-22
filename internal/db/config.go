package db

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Component identifies a bounded database client component.
type Component string

const (
	ComponentServer      Component = "server"
	ComponentKubeproxy   Component = "kubeproxy"
	ComponentMaintenance Component = "maintenance"
	ComponentTool        Component = "tool"
)

// PoolConfig contains the complete pgx pool budget for one process.
type PoolConfig struct {
	Component Component

	MaxConns int32
	MinConns int32

	EventDispatcherListeners int32
	AgentGatewayListeners    int32

	MaxConnLifetime       time.Duration
	MaxConnLifetimeJitter time.Duration
	MaxConnIdleTime       time.Duration
	HealthCheckPeriod     time.Duration
	ConnectTimeout        time.Duration
}

// DefaultPoolConfig returns the approved component budget.
func DefaultPoolConfig(component Component) PoolConfig {
	cfg := PoolConfig{
		Component:             component,
		MaxConnLifetime:       30 * time.Minute,
		MaxConnLifetimeJitter: 5 * time.Minute,
		MaxConnIdleTime:       5 * time.Minute,
		HealthCheckPeriod:     30 * time.Second,
		ConnectTimeout:        5 * time.Second,
	}
	switch component {
	case ComponentServer:
		cfg.MaxConns = 20
		cfg.MinConns = 2
		cfg.EventDispatcherListeners = 1
		cfg.AgentGatewayListeners = 1
	case ComponentKubeproxy:
		cfg.MaxConns = 8
		cfg.MinConns = 1
	case ComponentMaintenance, ComponentTool:
		cfg.MaxConns = 4
	}
	return cfg
}

// ListenerReservationCount returns connections permanently reserved by listeners.
func (c PoolConfig) ListenerReservationCount() int32 {
	return c.EventDispatcherListeners + c.AgentGatewayListeners
}

// QueryCapacity returns connections available for queries and transactions.
func (c PoolConfig) QueryCapacity() int32 {
	return c.MaxConns - c.ListenerReservationCount()
}

// Validate checks a complete pool configuration.
func (c PoolConfig) Validate() error {
	switch c.Component {
	case ComponentServer, ComponentKubeproxy, ComponentMaintenance, ComponentTool:
	default:
		return fmt.Errorf("db: unknown component %q", c.Component)
	}
	if c.MaxConns <= 0 {
		return errors.New("db: MaxConns must be positive")
	}
	if c.MinConns < 0 || c.MinConns > c.MaxConns {
		return errors.New("db: MinConns must be between zero and MaxConns")
	}
	if c.EventDispatcherListeners < 0 || c.EventDispatcherListeners > 1 {
		return errors.New("db: EventDispatcherListeners must be zero or one")
	}
	if c.AgentGatewayListeners < 0 || c.AgentGatewayListeners > 1 {
		return errors.New("db: AgentGatewayListeners must be zero or one")
	}
	if c.QueryCapacity() < 4 {
		return errors.New("db: pool must leave at least four query connections after listener reservations")
	}
	if c.MaxConnLifetime <= 0 {
		return errors.New("db: MaxConnLifetime must be positive")
	}
	if c.MaxConnLifetimeJitter < 0 || c.MaxConnLifetimeJitter > c.MaxConnLifetime {
		return errors.New("db: MaxConnLifetimeJitter must be between zero and MaxConnLifetime")
	}
	if c.MaxConnIdleTime <= 0 || c.HealthCheckPeriod <= 0 || c.ConnectTimeout <= 0 {
		return errors.New("db: idle, health-check, and connect timeouts must be positive")
	}
	return nil
}

// ApplyTo applies a validated configuration to pgx.
func (c PoolConfig) ApplyTo(config *pgxpool.Config) error {
	if config == nil {
		return errors.New("db: pgx pool config is required")
	}
	if err := c.Validate(); err != nil {
		return err
	}
	config.MaxConns = c.MaxConns
	config.MinConns = c.MinConns
	config.MaxConnLifetime = c.MaxConnLifetime
	config.MaxConnLifetimeJitter = c.MaxConnLifetimeJitter
	config.MaxConnIdleTime = c.MaxConnIdleTime
	config.HealthCheckPeriod = c.HealthCheckPeriod
	config.ConnConfig.ConnectTimeout = c.ConnectTimeout
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = map[string]string{}
	}
	config.ConnConfig.RuntimeParams["application_name"] = "inari-" + string(c.Component)
	return nil
}

// DatabaseBudget describes all pgx clients sharing one PostgreSQL ceiling.
type DatabaseBudget struct {
	Server      PoolConfig
	Kubeproxy   PoolConfig
	Maintenance PoolConfig

	ServerReplicas    int32
	KubeproxyReplicas int32
	MaintenanceJobs   int32
	Headroom          int32
}

// DefaultDatabaseBudget returns the selected 2/1/1 fixture with 16 headroom connections.
func DefaultDatabaseBudget() DatabaseBudget {
	return DatabaseBudget{
		Server:            DefaultPoolConfig(ComponentServer),
		Kubeproxy:         DefaultPoolConfig(ComponentKubeproxy),
		Maintenance:       DefaultPoolConfig(ComponentMaintenance),
		ServerReplicas:    2,
		KubeproxyReplicas: 1,
		MaintenanceJobs:   1,
		Headroom:          16,
	}
}

// RequiredMaxConnections computes the minimum PostgreSQL connection ceiling.
func (b DatabaseBudget) RequiredMaxConnections() (int32, error) {
	if b.ServerReplicas < 0 || b.KubeproxyReplicas < 0 || b.MaintenanceJobs < 0 || b.Headroom < 0 {
		return 0, errors.New("db: replica counts and headroom must not be negative")
	}
	for _, cfg := range []PoolConfig{b.Server, b.Kubeproxy, b.Maintenance} {
		if err := cfg.Validate(); err != nil {
			return 0, err
		}
	}
	total := uint64(b.Server.MaxConns)*uint64(b.ServerReplicas) +
		uint64(b.Kubeproxy.MaxConns)*uint64(b.KubeproxyReplicas) +
		uint64(b.Maintenance.MaxConns)*uint64(b.MaintenanceJobs) + uint64(b.Headroom)
	if total > uint64(math.MaxInt32) {
		return 0, errors.New("db: required max_connections exceeds int32")
	}
	return int32(total), nil
}
