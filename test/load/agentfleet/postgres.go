package agentfleet

import "strings"

// QueryFamily maps normalized SQL to stable low-cardinality hot-path families;
// raw SQL and parameter values never enter committed evidence.
func QueryFamily(query string) string {
	normalized := strings.ToLower(strings.Join(strings.Fields(query), " "))
	switch {
	case strings.Contains(normalized, "from agent_commands") && strings.Contains(normalized, "status = 'pending'"):
		return "command_poll"
	case strings.Contains(normalized, "from agent_commands"):
		return "command_ack_wait"
	case strings.Contains(normalized, "insert into capabilities") || strings.Contains(normalized, "update capabilities"):
		return "capability_upsert"
	case strings.Contains(normalized, "delete from capabilities") || strings.Contains(normalized, "deleted_at"):
		return "capability_finalize"
	case strings.Contains(normalized, "cluster_addons"):
		return "status_addon"
	case strings.Contains(normalized, "resource_instances") && strings.Contains(normalized, "observed_revision"):
		return "status_app"
	case strings.Contains(normalized, "resource_instances") && strings.HasPrefix(normalized, "update"):
		return "status_generic"
	case strings.Contains(normalized, "resource_instances") && strings.HasPrefix(normalized, "insert"):
		return "fixture_setup"
	case strings.Contains(normalized, "update clusters") && strings.Contains(normalized, "last_seen_at"):
		return "heartbeat"
	case strings.Contains(normalized, "outbox"):
		return "outbox_relay"
	default:
		return "other"
	}
}
