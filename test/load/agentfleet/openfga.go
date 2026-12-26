package agentfleet

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
)

// ParentAssignments is the exact expected OpenFGA hierarchy for a fixture.
func ParentAssignments(fixture *FleetFixture) []authz.Tuple {
	if fixture == nil {
		return nil
	}
	tuples := make([]authz.Tuple, 0, len(fixture.Clusters)+len(fixture.Instances)+1)
	for _, cluster := range fixture.Clusters {
		tuples = append(tuples, authz.Tuple{User: authz.OrgObject(cluster.OrgID), Relation: authz.RelationParent, Object: authz.ClusterObject(cluster.ID)})
	}
	for _, instance := range fixture.Instances {
		tuples = append(tuples, authz.Tuple{User: authz.ClusterObject(instance.ClusterID), Relation: authz.RelationParent, Object: authz.ResourceInstanceObject(instance.ID)})
	}
	tuples = append(tuples, authz.Tuple{User: authz.OrgObject(fixture.Extension.OrgID), Relation: authz.RelationParent, Object: authz.ExtensionObject(fixture.Extension.ID)})
	return tuples
}

// TupleWriter writes/deletes against an existing store/model only. It never
// invokes NewOpenFGAStore, whose current constructor creates a model version.
type TupleWriter struct {
	Endpoint   string
	StoreID    string
	StoreName  string
	ModelID    string
	HTTPClient *http.Client
}

func (w *TupleWriter) Write(ctx context.Context, tuples []authz.Tuple, delete bool) error {
	if w.Endpoint == "" || w.StoreID == "" {
		return fmt.Errorf("agentfleet: OpenFGA endpoint and existing store ID are required")
	}
	client := w.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	for start := 0; start < len(tuples); start += 100 {
		end := min(start+100, len(tuples))
		entries := make([]map[string]string, 0, end-start)
		for _, tuple := range tuples[start:end] {
			entries = append(entries, map[string]string{"user": tuple.User, "relation": tuple.Relation, "object": tuple.Object})
		}
		body := map[string]any{}
		if delete {
			body["deletes"] = map[string]any{"tuple_keys": entries}
		} else {
			body["writes"] = map[string]any{"tuple_keys": entries}
		}
		if w.ModelID != "" {
			body["authorization_model_id"] = w.ModelID
		}
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(w.Endpoint, "/")+"/stores/"+w.StoreID+"/write", bytes.NewReader(raw))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("agentfleet: OpenFGA tuple write returned HTTP %d", resp.StatusCode)
		}
	}
	return nil
}
