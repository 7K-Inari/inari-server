// Package github implements gitprovider.Provider against the GitHub REST
// API, authenticated as a GitHub App installation (plan §12.1/2 — App
// credentials only, never PATs). The App private key is delivered to the
// control plane via ESO (mounted file); the installation token is minted
// on demand and cached briefly in memory.
package github

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
)

// UserIdentity attributes commits to a connected user's git host login
// (model C). Email defaults to the provider noreply address.
type UserIdentity struct {
	Login string
	Email string
}

// noreplyEmail is the privacy-preserving address GitHub routes to the
// user's account (used when the profile email is unavailable).
func noreplyEmail(login string) string {
	return login + "@users.noreply.github.com"
}

// AccessTokenFunc returns a valid user OAuth access token (model C). The
// backing service owns refresh/caching; the provider never persists tokens.
type AccessTokenFunc func(ctx context.Context) (string, error)

// Provider writes desired state to GitHub as an App installation
// (models A/B) or as a connected user via OAuth user tokens (model C).
type Provider struct {
	apiBase        string
	appID          int64
	installationID int64
	key            *rsa.PrivateKey
	http           *http.Client

	// Model C (user OAuth). userToken != nil selects user mode: no App JWT,
	// no installation token minting, commits carry author/committer, and
	// EnsureRepo may create repositories.
	userToken AccessTokenFunc
	identity  *UserIdentity

	mu       sync.Mutex
	token    string
	tokenExp time.Time
}

// Config carries GitHub App credentials (never a PAT).
type Config struct {
	AppID          int64
	InstallationID int64
	// PrivateKeyFile is the PEM path (delivered via ESO, §12.2).
	PrivateKeyFile string
	// APIBase overrides https://api.github.com (tests).
	APIBase string
}

// APIError is a failed GitHub API call. Body is truncated (log-size guard).
type APIError struct {
	Method string
	Path   string
	Status int
	Body   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("gitprovider github: %s %s: status %d: %s", e.Method, e.Path, e.Status, e.Body)
}

// indicatesRevoked reports whether a 401/403 plausibly means the app's
// credentials were suspended/revoked (vs. a permission-scope or rate-limit
// rejection, whose message GitHub includes in the body).
func (e *APIError) indicatesRevoked() bool {
	b := strings.ToLower(e.Body)
	switch {
	case strings.Contains(b, "rate limit"):
		return false
	case strings.Contains(b, "permission"):
		return false
	case strings.Contains(b, "workflow"):
		return false
	case strings.Contains(b, "not installed"):
		return false
	case strings.Contains(b, "resource not accessible by integration"):
		return false
	case strings.Contains(b, "integration"):
		return false
	}
	return true
}

func New(cfg Config) (*Provider, error) {
	raw, err := os.ReadFile(cfg.PrivateKeyFile)
	if err != nil {
		return nil, fmt.Errorf("gitprovider github: read app key: %w", err)
	}
	key, err := jwt.ParseRSAPrivateKeyFromPEM(raw)
	if err != nil {
		return nil, fmt.Errorf("gitprovider github: parse app key: %w", err)
	}
	return NewWithKey(cfg.AppID, cfg.InstallationID, key, cfg.APIBase), nil
}

// NewWithKey builds a Provider from an already-parsed App private key
// (used by the per-tenant resolver; key bytes are loaded once and reused).
func NewWithKey(appID, installationID int64, key *rsa.PrivateKey, apiBase string) *Provider {
	base := apiBase
	if base == "" {
		base = "https://api.github.com"
	}
	return &Provider{
		apiBase:        strings.TrimSuffix(base, "/"),
		appID:          appID,
		installationID: installationID,
		key:            key,
		http:           &http.Client{Timeout: 30 * time.Second},
	}
}

// NewUserProvider builds a model-C Provider authenticated with per-user
// OAuth access tokens (never a PAT). Commits are authored/committed as
// identity; EnsureRepo may create repositories the user can administer.
// apiBase is the connection's API base (allowlist-validated by the caller).
func NewUserProvider(token AccessTokenFunc, apiBase string, identity UserIdentity) *Provider {
	base := apiBase
	if base == "" {
		base = "https://api.github.com"
	}
	if identity.Email == "" {
		identity.Email = noreplyEmail(identity.Login)
	}
	return &Provider{
		apiBase:   strings.TrimSuffix(base, "/"),
		http:      &http.Client{Timeout: 30 * time.Second},
		userToken: token,
		identity:  &identity,
	}
}

// signAppJWT signs a short-lived App JWT (RS256, §12.1).
func signAppJWT(appID int64, key *rsa.PrivateKey) (string, error) {
	now := time.Now()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		IssuedAt:  jwt.NewNumericDate(now.Add(-30 * time.Second)),
		ExpiresAt: jwt.NewNumericDate(now.Add(9 * time.Minute)),
		Issuer:    fmt.Sprint(appID),
	})
	return tok.SignedString(key)
}

// appJWT signs a short-lived App JWT (RS256, §12.1).
func (p *Provider) appJWT() (string, error) {
	return signAppJWT(p.appID, p.key)
}

// bearerToken returns the credential for API calls: the user's OAuth token
// (model C) or an App installation token (models A/B).
func (p *Provider) bearerToken(ctx context.Context) (string, error) {
	if p.userToken != nil {
		return p.userToken(ctx)
	}
	return p.installationToken(ctx)
}

// installationToken mints (and caches) an installation access token.
func (p *Provider) installationToken(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.token != "" && time.Now().Before(p.tokenExp.Add(-time.Minute)) {
		return p.token, nil
	}
	jwtTok, err := p.appJWT()
	if err != nil {
		return "", err
	}
	url := fmt.Sprintf("%s/app/installations/%d/access_tokens", p.apiBase, p.installationID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+jwtTok)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := p.http.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		if len(body) > 512 {
			body = body[:512]
		}
		return "", &APIError{Method: http.MethodPost, Path: fmt.Sprintf("/app/installations/%d/access_tokens", p.installationID), Status: resp.StatusCode, Body: string(body)}
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	p.token, p.tokenExp = out.Token, out.ExpiresAt
	return p.token, nil
}

// do performs an authenticated API call. body may be nil.
func (p *Provider) do(ctx context.Context, method, path string, body, out any) (int, error) {
	tok, err := p.bearerToken(ctx)
	if err != nil {
		return 0, err
	}
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.apiBase+path, rdr)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/vnd.github+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode >= 400 {
		body := string(raw)
		if len(body) > 512 {
			body = body[:512]
		}
		return resp.StatusCode, &APIError{Method: method, Path: path, Status: resp.StatusCode, Body: body}
	}
	if out != nil && len(raw) > 0 {
		return resp.StatusCode, json.Unmarshal(raw, out)
	}
	return resp.StatusCode, nil
}

// splitRepo splits "owner/name" (optionally host-prefixed URL).
func splitRepo(repo string) (string, string, error) {
	repo = strings.TrimPrefix(repo, "https://github.com/")
	repo = strings.TrimSuffix(repo, ".git")
	parts := strings.Split(repo, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("gitprovider github: invalid repo %q (want owner/name)", repo)
	}
	return parts[0], parts[1], nil
}

func (p *Provider) EnsureRepo(ctx context.Context, repo string) (string, error) {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return "", err
	}
	status, err := p.do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s", owner, name), nil, nil)
	if status == http.StatusNotFound {
		if p.userToken != nil {
			return p.createUserRepo(ctx, owner, name)
		}
		return "", fmt.Errorf("gitprovider github: repo %s not found; create %s-inari-state via the tenant zone flow", repo, owner)
	}
	if err != nil {
		return "", err
	}
	return p.webBase() + "/" + owner + "/" + name + ".git", nil
}

// ErrRepoCreateForbidden: the connected user cannot create the repository
// (not their account and no org-admin permission). Never falls through to
// the platform "tenant zone flow" message — model C fails explicitly.
type ErrRepoCreateForbidden struct {
	Repo string
}

func (e *ErrRepoCreateForbidden) Error() string {
	return fmt.Sprintf("gitprovider github: connected user cannot create repo %s (needs own account or org admin)", e.Repo)
}

// createUserRepo creates a missing repository as the connected user: under
// their own account (POST /user/repos) or an org they administer
// (POST /orgs/{org}/repos). 403/404 from the org path means the user lacks
// permission — surfaced as ErrRepoCreateForbidden.
func (p *Provider) createUserRepo(ctx context.Context, owner, name string) (string, error) {
	body := map[string]any{"name": name, "private": true}
	var path string
	if strings.EqualFold(owner, p.identity.Login) {
		path = "/user/repos"
	} else {
		path = fmt.Sprintf("/orgs/%s/repos", owner)
	}
	status, err := p.do(ctx, http.MethodPost, path, body, nil)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && (apiErr.Status == http.StatusForbidden || apiErr.Status == http.StatusNotFound) {
			return "", &ErrRepoCreateForbidden{Repo: owner + "/" + name}
		}
		if apiErr != nil && apiErr.Status == http.StatusUnprocessableEntity {
			// Raced with another creator: treat as existing.
			return p.webBase() + "/" + owner + "/" + name + ".git", nil
		}
		return "", err
	}
	_ = status
	return p.webBase() + "/" + owner + "/" + name + ".git", nil
}

// webBase derives the clone-URL host from the API base: api.github.com maps
// to github.com; a GitHub Enterprise <host>/api/v3 maps to <host>.
func (p *Provider) webBase() string {
	return webBaseFrom(p.apiBase)
}

func (p *Provider) CommitFiles(ctx context.Context, repo, branch string, files []gitprovider.File, message string) (*gitprovider.Result, error) {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return nil, err
	}
	sha, err := p.commitTree(ctx, owner, name, branch, files, message)
	if err != nil {
		return nil, err
	}
	return &gitprovider.Result{CommitSHA: sha}, nil
}

type existingPullRequest struct {
	HTMLURL string `json:"html_url"`
	Head    struct {
		SHA string `json:"sha"`
	} `json:"head"`
}

func (p *Provider) findOpenPullRequest(ctx context.Context, owner, name, head, base string) (*existingPullRequest, error) {
	var existing []existingPullRequest
	query := url.Values{}
	query.Set("state", "open")
	query.Set("head", owner+":"+head)
	query.Set("base", base)
	if _, err := p.do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s/pulls?%s", owner, name, query.Encode()), nil, &existing); err != nil {
		return nil, err
	}
	if len(existing) == 0 {
		return nil, nil
	}
	if len(existing) != 1 {
		return nil, fmt.Errorf("gitprovider github: found %d open PRs for %s/%s head %s base %s", len(existing), owner, name, head, base)
	}
	return &existing[0], nil
}

func (p *Provider) OpenPR(ctx context.Context, repo, base, title, body string, files []gitprovider.File) (*gitprovider.Result, error) {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return nil, err
	}
	head := gitprovider.PRHead(repo, base, title, files)
	existing, err := p.findOpenPullRequest(ctx, owner, name, head, base)
	if err != nil {
		return nil, fmt.Errorf("gitprovider github: find existing PR before write: %w", err)
	}
	if existing != nil {
		return &gitprovider.Result{CommitSHA: existing.Head.SHA, PRURL: existing.HTMLURL, Reused: true}, nil
	}

	sha, converged, err := p.convergedBranchHead(ctx, owner, name, head, files)
	if err != nil {
		return nil, fmt.Errorf("gitprovider github: inspect existing PR branch: %w", err)
	}
	if !converged {
		sha, err = p.commitTree(ctx, owner, name, head, files, title)
		if err != nil {
			return nil, err
		}
	}
	var pr struct {
		HTMLURL string `json:"html_url"`
	}
	_, createErr := p.do(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/%s/pulls", owner, name), map[string]string{
		"title": title, "head": head, "base": base, "body": body,
	}, &pr)
	if createErr == nil {
		return &gitprovider.Result{CommitSHA: sha, PRURL: pr.HTMLURL}, nil
	}
	var apiErr *APIError
	if !errors.As(createErr, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity {
		return nil, createErr
	}
	existing, err = p.findOpenPullRequest(ctx, owner, name, head, base)
	if err != nil {
		return nil, fmt.Errorf("gitprovider github: find existing PR after create conflict: %w", err)
	}
	if existing == nil {
		return nil, createErr
	}
	if existing.Head.SHA != "" {
		sha = existing.Head.SHA
	}
	return &gitprovider.Result{CommitSHA: sha, PRURL: existing.HTMLURL, Reused: true}, nil
}

// maxCommitAttempts bounds the compare-and-swap retry when a concurrent
// committer advances the branch between our ref read and ref update.
const maxCommitAttempts = 4

// advanceRef points branch at commitSHA — never with force. create is the
// empty-repo first-commit path (POST refs instead of PATCH).
func (p *Provider) advanceRef(ctx context.Context, base, branch, commitSHA string, create bool) error {
	if create {
		_, err := p.do(ctx, http.MethodPost, base+"/git/refs", map[string]string{
			"ref": "refs/heads/" + branch, "sha": commitSHA,
		}, nil)
		return err
	}
	_, err := p.do(ctx, http.MethodPatch, base+"/git/refs/heads/"+branch, map[string]any{
		"sha": commitSHA, "force": false,
	}, nil)
	return err
}

// isRefConflict reports whether err is a raced ref update/creation (422:
// non-fast-forward, or reference-already-exists on the create path) — the
// branch moved under us; the caller retries on the fresh base. A bad-SHA
// 422 cannot occur here (the commit was just created).
func isRefConflict(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusUnprocessableEntity
}

// DeleteFiles removes paths via a tree whose entries carry a null SHA
// (GitHub tree API deletion semantics). Missing paths are silently ignored
// by the API, so retries are idempotent. The ref advance is compare-and-swap
// (no force) with bounded retry, same as commitTree.
func (p *Provider) DeleteFiles(ctx context.Context, repo, branch string, paths []string, message string) (*gitprovider.Result, error) {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return nil, err
	}
	base := fmt.Sprintf("/repos/%s/%s", owner, name)
	var lastErr error
	for range maxCommitAttempts {
		sha, conflict, err := p.deleteFilesOnce(ctx, base, branch, paths, message)
		if err == nil {
			return &gitprovider.Result{CommitSHA: sha}, nil
		}
		if !conflict {
			return nil, err
		}
		lastErr = err
	}
	return nil, fmt.Errorf("gitprovider github: delete on %s branch %s keeps conflicting: %w", base, branch, lastErr)
}

func (p *Provider) deleteFilesOnce(ctx context.Context, base, branch string, paths []string, message string) (string, bool, error) {
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if _, err := p.do(ctx, http.MethodGet, base+"/git/ref/heads/"+branch, nil, &ref); err != nil {
		return "", false, err
	}
	type treeEntry struct {
		Path string  `json:"path"`
		Mode string  `json:"mode"`
		Type string  `json:"type"`
		SHA  *string `json:"sha"`
	}
	entries := make([]treeEntry, 0, len(paths))
	for _, path := range paths {
		entries = append(entries, treeEntry{Path: path, Mode: "100644", Type: "blob", SHA: nil})
	}
	var tree struct {
		SHA string `json:"sha"`
	}
	if _, err := p.do(ctx, http.MethodPost, base+"/git/trees", map[string]any{
		"base_tree": ref.Object.SHA, "tree": entries,
	}, &tree); err != nil {
		return "", false, err
	}
	var commit struct {
		SHA string `json:"sha"`
	}
	commitReq := map[string]any{"message": message, "tree": tree.SHA, "parents": []string{ref.Object.SHA}}
	for k, v := range p.attribution() {
		commitReq[k] = v
	}
	if _, err := p.do(ctx, http.MethodPost, base+"/git/commits", commitReq, &commit); err != nil {
		return "", false, err
	}
	if err := p.advanceRef(ctx, base, branch, commit.SHA, false); err != nil {
		return "", isRefConflict(err), err
	}
	return commit.SHA, false, nil
}

func (p *Provider) ReadFile(ctx context.Context, repo, branch, path string) (string, error) {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return "", err
	}
	var out struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	status, err := p.do(ctx, http.MethodGet,
		fmt.Sprintf("/repos/%s/%s/contents/%s?ref=%s", owner, name, path, branch), nil, &out)
	if status == http.StatusNotFound {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(out.Content, "\n", ""))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// attribution returns the author/committer payload for model C commits,
// or nil for App installations (models A/B keep bot attribution payloads).
func (p *Provider) attribution() map[string]any {
	if p.identity == nil {
		return nil
	}
	id := map[string]string{"name": p.identity.Login, "email": p.identity.Email}
	return map[string]any{"author": id, "committer": id}
}

func (p *Provider) createTree(ctx context.Context, base, baseSHA string, files []gitprovider.File) (string, error) {
	type treeEntry struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
		Type string `json:"type"`
		SHA  string `json:"sha"`
	}
	entries := make([]treeEntry, 0, len(files))
	for _, f := range files {
		var blob struct {
			SHA string `json:"sha"`
		}
		if _, err := p.do(ctx, http.MethodPost, base+"/git/blobs", map[string]string{
			"content":  base64.StdEncoding.EncodeToString(f.Content),
			"encoding": "base64",
		}, &blob); err != nil {
			return "", err
		}
		entries = append(entries, treeEntry{Path: f.Path, Mode: "100644", Type: "blob", SHA: blob.SHA})
	}

	treeReq := map[string]any{"tree": entries}
	if baseSHA != "" {
		treeReq["base_tree"] = baseSHA
	}
	var tree struct {
		SHA string `json:"sha"`
	}
	if _, err := p.do(ctx, http.MethodPost, base+"/git/trees", treeReq, &tree); err != nil {
		return "", err
	}
	return tree.SHA, nil
}

// convergedBranchHead returns an existing content-addressed branch head only
// when applying files to that head produces exactly its current tree. Blob and
// tree objects are content-addressed; no commit or ref is mutated by this probe.
func (p *Provider) convergedBranchHead(ctx context.Context, owner, name, branch string, files []gitprovider.File) (string, bool, error) {
	base := fmt.Sprintf("/repos/%s/%s", owner, name)
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	status, err := p.do(ctx, http.MethodGet, base+"/git/ref/heads/"+branch, nil, &ref)
	if status == http.StatusNotFound || status == http.StatusConflict {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if ref.Object.SHA == "" {
		return "", false, fmt.Errorf("gitprovider github: branch %s returned an empty head", branch)
	}
	var headCommit struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if _, err := p.do(ctx, http.MethodGet, base+"/git/commits/"+ref.Object.SHA, nil, &headCommit); err != nil {
		return "", false, err
	}
	desiredTree, err := p.createTree(ctx, base, ref.Object.SHA, files)
	if err != nil {
		return "", false, err
	}
	if headCommit.Tree.SHA != "" && headCommit.Tree.SHA == desiredTree {
		return ref.Object.SHA, true, nil
	}
	return "", false, nil
}

// commitTree creates blobs → tree → commit → ref update on branch, with
// compare-and-swap semantics: the ref update never forces, so a racing
// commit (concurrent cluster registrations, or an ops reconcile racing a
// TZF write on the platform repo) surfaces as a 422 conflict retried on
// the fresh base instead of silently discarding the other writer's files
// (lost update via force-push). Callers upsert disjoint paths and render
// deterministically, so re-applying the same file set atop the moved base
// is safe.
func (p *Provider) commitTree(ctx context.Context, owner, name, branch string, files []gitprovider.File, message string) (string, error) {
	var lastErr error
	for range maxCommitAttempts {
		sha, conflict, err := p.commitTreeOnce(ctx, owner, name, branch, files, message)
		if err == nil {
			return sha, nil
		}
		if !conflict {
			return "", err
		}
		lastErr = err
	}
	return "", fmt.Errorf("gitprovider github: commit to %s/%s branch %s keeps conflicting: %w", owner, name, branch, lastErr)
}

func (p *Provider) commitTreeOnce(ctx context.Context, owner, name, branch string, files []gitprovider.File, message string) (string, bool, error) {
	base := fmt.Sprintf("/repos/%s/%s", owner, name)

	var baseSHA string
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	status, err := p.do(ctx, http.MethodGet, base+"/git/ref/heads/"+branch, nil, &ref)
	if err != nil && status != http.StatusNotFound && status != http.StatusConflict {
		return "", false, err
	}
	if status == http.StatusNotFound || status == http.StatusConflict {
		// Empty repo: GitHub answers 404 (missing ref) or 409 ("Git
		// Repository is empty"). The git-database API (blobs/trees) also 409s
		// while a repo has zero commits, so seed it through the Contents API
		// (which accepts the first commit) and then take the normal path.
		if s, err := p.do(ctx, http.MethodPut, base+"/contents/.inari-init", map[string]any{
			"message": "chore: initialize repository",
			"content": base64.StdEncoding.EncodeToString([]byte("initialized by inari\n")),
			"branch":  branch,
		}, nil); err != nil && s != http.StatusUnprocessableEntity {
			return "", false, fmt.Errorf("gitprovider github: seed empty repo: %w", err)
		}
		if _, err := p.do(ctx, http.MethodGet, base+"/git/ref/heads/"+branch, nil, &ref); err != nil {
			return "", false, err
		}
		baseSHA = ref.Object.SHA
	} else {
		baseSHA = ref.Object.SHA
	}

	treeSHA, err := p.createTree(ctx, base, baseSHA, files)
	if err != nil {
		return "", false, err
	}

	commitReq := map[string]any{"message": message, "tree": treeSHA}
	for k, v := range p.attribution() {
		commitReq[k] = v
	}
	if baseSHA != "" {
		commitReq["parents"] = []string{baseSHA}
	}
	var commit struct {
		SHA string `json:"sha"`
	}
	if _, err := p.do(ctx, http.MethodPost, base+"/git/commits", commitReq, &commit); err != nil {
		return "", false, err
	}

	if err := p.advanceRef(ctx, base, branch, commit.SHA, baseSHA == ""); err != nil {
		return "", isRefConflict(err), err
	}
	return commit.SHA, false, nil
}
