package agentfleet

import "testing"

func TestQueryFamilyHotPaths(t *testing.T) {
	cases := map[string]string{
		`SELECT id FROM agent_commands WHERE cluster_id = $1 AND (status = 'pending' OR status = 'delivered')`: "command_poll",
		`SELECT id FROM agent_commands WHERE id = $1`:                                                          "command_ack_wait",
		`UPDATE resource_instances SET health=$1 WHERE cluster_id=$2`:                                          "status_generic",
		`INSERT INTO capabilities (id) VALUES ($1) ON CONFLICT DO UPDATE`:                                      "capability_upsert",
		`UPDATE clusters SET last_seen_at=now() WHERE id=$1`:                                                   "heartbeat",
		`SELECT * FROM outbox WHERE published_at IS NULL FOR UPDATE SKIP LOCKED`:                               "outbox_relay",
		`SELECT 1`: "other",
	}
	for query, expected := range cases {
		if got := QueryFamily(query); got != expected {
			t.Errorf("QueryFamily(%q) = %q, want %q", query, got, expected)
		}
	}
}
