package db

// PostgreSQL notification channels created by 0001_v1_schema.sql. Notifications
// are commit-safe, lossy wakeups only; durable rows remain the source of truth.
const (
	// AgentCommandsChannel carries JSON clusterId, commandId and status fields
	// for new pending commands and transitions to acked/nacked.
	AgentCommandsChannel = "inari_agent_commands"
	// AgentSessionsChannel carries JSON clusterId, sessionId and ownerInstance
	// fields only when a cluster's fencing generation changes.
	AgentSessionsChannel = "inari_agent_sessions"
	// OutboxEventsChannel carries JSON eventId and eventType fields after an
	// outbox insert; event payloads are never included in notifications.
	OutboxEventsChannel = "inari_outbox_events"
)
