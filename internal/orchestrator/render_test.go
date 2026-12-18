package orchestrator

import "testing"

func TestRepoPathDeterministic(t *testing.T) {
	p := RepoPath("c1", "curated:postgres-aws", "inst-1")
	if p != "clusters/c1/curated:postgres-aws/inst-1" {
		t.Errorf("RepoPath = %q", p)
	}
}
