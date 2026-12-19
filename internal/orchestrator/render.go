package orchestrator

import "fmt"

// RepoPath is the deterministic location of an instance's manifests in the
// tenant state repo: clusters/<cluster>/<item>/<instance>/.
func RepoPath(clusterID, itemID, instanceID string) string {
	return fmt.Sprintf("clusters/%s/%s/%s", clusterID, itemID, instanceID)
}
