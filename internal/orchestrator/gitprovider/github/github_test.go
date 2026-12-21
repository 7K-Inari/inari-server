package github

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
)

func testProvider(t *testing.T, handler http.Handler) *Provider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	keyFile := filepath.Join(t.TempDir(), "app.pem")
	if err := os.WriteFile(keyFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	p, err := New(Config{AppID: 1, InstallationID: 2, PrivateKeyFile: keyFile, APIBase: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// mux serves token minting plus the given API handler.
func mux(t *testing.T, tokenCalls *int32, api http.HandlerFunc) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app/installations/2/access_tokens" {
			if tokenCalls != nil {
				atomic.AddInt32(tokenCalls, 1)
			}
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token": "tok", "expires_at": "2099-01-01T00:00:00Z",
			})
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		api(w, r)
	})
}

func TestEnsureRepoNotFound(t *testing.T) {
	p := testProvider(t, mux(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	_, err := p.EnsureRepo(context.Background(), "acme/missing")
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("err = %v, want not-found", err)
	}
}

func TestEnsureRepoBadName(t *testing.T) {
	p := testProvider(t, mux(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	if _, err := p.EnsureRepo(context.Background(), "no-slash"); err == nil {
		t.Fatal("want error for repo without owner/name")
	}
}

func TestCommitFilesWritesTreeAndAdvancesRef(t *testing.T) {
	var paths []string
	var patchedRef bool
	p := testProvider(t, mux(t, nil, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/state/git/ref/heads/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "base123"}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/blobs"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "blob1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/trees"):
			var req struct {
				Tree []struct {
					Path string `json:"path"`
				} `json:"tree"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			for _, e := range req.Tree {
				paths = append(paths, e.Path)
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "tree1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/commits"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "commit1"})
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/git/refs/heads/"):
			patchedRef = true
			_ = json.NewEncoder(w).Encode(map[string]any{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	res, err := p.CommitFiles(context.Background(), "acme/state", "main",
		[]gitprovider.File{{Path: "a/b.yaml", Content: []byte("x")}}, "msg")
	if err != nil {
		t.Fatal(err)
	}
	if res.CommitSHA != "commit1" {
		t.Errorf("sha = %q", res.CommitSHA)
	}
	if len(paths) != 1 || paths[0] != "a/b.yaml" {
		t.Errorf("tree paths = %v", paths)
	}
	if !patchedRef {
		t.Error("branch ref was not advanced")
	}
}

// Ref advances are compare-and-swap: a racing commit (422 non-fast-forward)
// rebuilds on the fresh base and retries instead of force-pushing over the
// other writer's files.
func TestCommitFilesRetriesOnRefConflict(t *testing.T) {
	var refReads, patchCalls int32
	var sawForce bool
	p := testProvider(t, mux(t, nil, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/state/git/ref/heads/"):
			atomic.AddInt32(&refReads, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "base123"}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/blobs"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "blob1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/trees"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "tree1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/commits"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "commit1"})
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/git/refs/heads/"):
			var body struct {
				Force bool `json:"force"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Force {
				sawForce = true
			}
			if atomic.AddInt32(&patchCalls, 1) == 1 {
				// First attempt loses the race.
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": "Update is not a fast forward"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	res, err := p.CommitFiles(context.Background(), "acme/state", "main",
		[]gitprovider.File{{Path: "a/b.yaml", Content: []byte("x")}}, "msg")
	if err != nil {
		t.Fatal(err)
	}
	if res.CommitSHA != "commit1" {
		t.Errorf("sha = %q", res.CommitSHA)
	}
	if got := atomic.LoadInt32(&patchCalls); got != 2 {
		t.Errorf("ref updates = %d, want 2 (conflict then retry)", got)
	}
	if got := atomic.LoadInt32(&refReads); got != 2 {
		t.Errorf("ref reads = %d, want 2 (fresh base after conflict)", got)
	}
	if sawForce {
		t.Error("ref update must never force (lost-update hazard)")
	}
}

func TestCommitFilesSeedsEmptyRepo(t *testing.T) {
	var createdRef, seeded bool
	p := testProvider(t, mux(t, nil, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/git/ref/heads/"):
			if !seeded {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "seed123"}})
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/contents/.inari-init"):
			seeded = true
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/blobs"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "blob1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/trees"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "tree1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/commits"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "commit1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/refs"):
			createdRef = true
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/git/refs/heads/"):
			createdRef = true
			_ = json.NewEncoder(w).Encode(map[string]any{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	if _, err := p.CommitFiles(context.Background(), "acme/state", "main",
		[]gitprovider.File{{Path: "x.yaml", Content: []byte("x")}}, "init"); err != nil {
		t.Fatal(err)
	}
	if !createdRef {
		t.Error("expected POST /git/refs for empty repo")
	}
}

func TestCommitFilesSeedsEmptyRepoOnConflict(t *testing.T) {
	// GitHub answers 409 "Git Repository is empty" (not 404) when reading a
	// ref on a repo with no commits; the provider must seed a root commit.
	var createdRef, seeded bool
	p := testProvider(t, mux(t, nil, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/git/ref/heads/"):
			if !seeded {
				w.WriteHeader(http.StatusConflict)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "seed123"}})
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/contents/.inari-init"):
			seeded = true
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/blobs"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "blob1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/trees"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "tree1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/commits"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "commit1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/refs"):
			createdRef = true
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/git/refs/heads/"):
			createdRef = true
			_ = json.NewEncoder(w).Encode(map[string]any{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	if _, err := p.CommitFiles(context.Background(), "acme/state", "main",
		[]gitprovider.File{{Path: "x.yaml", Content: []byte("x")}}, "init"); err != nil {
		t.Fatal(err)
	}
	if !createdRef {
		t.Error("expected POST /git/refs for empty repo (409)")
	}
}

func TestInstallationTokenCached(t *testing.T) {
	var tokenCalls int32
	p := testProvider(t, mux(t, &tokenCalls, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	ctx := context.Background()
	_, _ = p.EnsureRepo(ctx, "acme/state")
	_, _ = p.EnsureRepo(ctx, "acme/state")
	if n := atomic.LoadInt32(&tokenCalls); n != 1 {
		t.Errorf("token minted %d times, want 1 (cached)", n)
	}
}

func TestOpenPR(t *testing.T) {
	var prCreated bool
	p := testProvider(t, mux(t, nil, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/git/ref/heads/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "base123"}})
		case strings.HasSuffix(r.URL.Path, "/git/blobs"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "blob1"})
		case strings.HasSuffix(r.URL.Path, "/git/trees"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "tree1"})
		case strings.HasSuffix(r.URL.Path, "/git/commits"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "commit1"})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls"):
			_ = json.NewEncoder(w).Encode([]map[string]string{})
		case strings.HasSuffix(r.URL.Path, "/pulls"):
			prCreated = true
			_ = json.NewEncoder(w).Encode(map[string]string{"html_url": "https://github.com/acme/state/pull/1"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	res, err := p.OpenPR(context.Background(), "acme/state", "main", "deploy x", "", []gitprovider.File{{Path: "x", Content: []byte("y")}})
	if err != nil {
		t.Fatal(err)
	}
	if !prCreated || res.PRURL != "https://github.com/acme/state/pull/1" {
		t.Errorf("prCreated=%v url=%q", prCreated, res.PRURL)
	}
}

func TestOpenPRReusesExistingOnReplay(t *testing.T) {
	createCalls := 0
	lookupCalls := 0
	commitCalls := 0
	refWrites := 0
	prExists := false
	p := testProvider(t, mux(t, nil, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/git/ref/heads/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "base123"}})
		case strings.Contains(r.URL.Path, "/git/refs/heads/"):
			refWrites++
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case strings.HasSuffix(r.URL.Path, "/git/blobs"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "blob1"})
		case strings.HasSuffix(r.URL.Path, "/git/trees"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "tree1"})
		case strings.HasSuffix(r.URL.Path, "/git/commits"):
			commitCalls++
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "commit1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
			createCalls++
			if prExists {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": "A pull request already exists"})
				return
			}
			prExists = true
			_ = json.NewEncoder(w).Encode(map[string]string{"html_url": "https://github.com/acme/state/pull/1"})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls"):
			lookupCalls++
			if !prExists {
				_ = json.NewEncoder(w).Encode([]map[string]string{})
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{{"html_url": "https://github.com/acme/state/pull/1", "head": map[string]string{"sha": "commit1"}}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	files := []gitprovider.File{{Path: "x", Content: []byte("y")}}
	first, err := p.OpenPR(context.Background(), "acme/state", "main", "deploy x", "", files)
	if err != nil {
		t.Fatal(err)
	}
	second, err := p.OpenPR(context.Background(), "acme/state", "main", "deploy x", "", files)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Reused || second.PRURL != first.PRURL || second.CommitSHA != first.CommitSHA {
		t.Fatalf("replay result = first %+v second %+v", first, second)
	}
	if createCalls != 1 || lookupCalls != 2 || commitCalls != 1 || refWrites != 1 {
		t.Fatalf("replay writes: create=%d lookups=%d commits=%d refs=%d; want 1/2/1/1", createCalls, lookupCalls, commitCalls, refWrites)
	}
}

func TestOpenPRRecoversCreateConflictAfterWrite(t *testing.T) {
	lookupCalls := 0
	p := testProvider(t, mux(t, nil, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/git/ref/heads/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "base123"}})
		case strings.HasSuffix(r.URL.Path, "/git/blobs"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "blob1"})
		case strings.HasSuffix(r.URL.Path, "/git/trees"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "tree1"})
		case strings.HasSuffix(r.URL.Path, "/git/commits"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "commit1"})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls"):
			lookupCalls++
			if lookupCalls == 1 {
				_ = json.NewEncoder(w).Encode([]map[string]string{})
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{{"html_url": "https://github.com/acme/state/pull/1", "head": map[string]string{"sha": "commit1"}}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "A pull request already exists"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	result, err := p.OpenPR(context.Background(), "acme/state", "main", "deploy x", "", []gitprovider.File{{Path: "x", Content: []byte("y")}})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Reused || result.PRURL != "https://github.com/acme/state/pull/1" || lookupCalls != 2 {
		t.Fatalf("create-conflict recovery result=%+v lookups=%d, want reused PR after pre-write miss and post-conflict lookup", result, lookupCalls)
	}
}

func TestOpenPRRetryAfterBranchWriteDoesNotRewrite(t *testing.T) {
	postCalls := 0
	commitCalls := 0
	refWrites := 0
	headSHA := "base123"
	headTree := "base-tree"
	p := testProvider(t, mux(t, nil, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/git/ref/heads/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": headSHA}})
		case strings.Contains(r.URL.Path, "/git/refs/heads/"):
			refWrites++
			headSHA = "commit1"
			headTree = "desired-tree"
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case strings.HasSuffix(r.URL.Path, "/git/blobs"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "blob1"})
		case strings.HasSuffix(r.URL.Path, "/git/trees"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "desired-tree"})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/git/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"tree": map[string]string{"sha": headTree}})
		case strings.HasSuffix(r.URL.Path, "/git/commits"):
			commitCalls++
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "commit1"})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls"):
			_ = json.NewEncoder(w).Encode([]map[string]string{})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
			postCalls++
			if postCalls == 1 {
				connection, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = connection.Close()
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"html_url": "https://github.com/acme/state/pull/1"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	files := []gitprovider.File{{Path: "x", Content: []byte("y")}}
	if _, err := p.OpenPR(context.Background(), "acme/state", "main", "deploy x", "", files); err == nil {
		t.Fatal("first call unexpectedly succeeded despite the lost PR response")
	}
	if _, err := p.OpenPR(context.Background(), "acme/state", "main", "deploy x", "", files); err != nil {
		t.Fatal(err)
	}
	if commitCalls != 1 || refWrites != 1 {
		t.Fatalf("retry after branch side effect performed commits=%d ref writes=%d; want 1/1", commitCalls, refWrites)
	}
}

func TestOpenPRDivergentBranchDoesNotReuseHead(t *testing.T) {
	commitCalls := 0
	refWrites := 0
	p := testProvider(t, mux(t, nil, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/git/ref/heads/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "base123"}})
		case strings.Contains(r.URL.Path, "/git/refs/heads/"):
			refWrites++
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case strings.HasSuffix(r.URL.Path, "/git/blobs"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "blob1"})
		case strings.HasSuffix(r.URL.Path, "/git/trees"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "desired-tree"})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/git/commits/base123"):
			_ = json.NewEncoder(w).Encode(map[string]any{"tree": map[string]string{"sha": "divergent-tree"}})
		case strings.HasSuffix(r.URL.Path, "/git/commits"):
			commitCalls++
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "commit1"})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls"):
			_ = json.NewEncoder(w).Encode([]map[string]string{})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
			_ = json.NewEncoder(w).Encode(map[string]string{"html_url": "https://github.com/acme/state/pull/1"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	result, err := p.OpenPR(context.Background(), "acme/state", "main", "deploy x", "", []gitprovider.File{{Path: "x", Content: []byte("y")}})
	if err != nil {
		t.Fatal(err)
	}
	if result.CommitSHA != "commit1" || commitCalls != 1 || refWrites != 1 {
		t.Fatalf("divergent branch result=%+v commits=%d ref writes=%d; want new commit1 and 1/1", result, commitCalls, refWrites)
	}
}
