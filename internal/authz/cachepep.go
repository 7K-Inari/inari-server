package authz

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/metrics"
)

// pepGenerationKey is the shared invalidation counter for the PEP cache.
// CachedAuthorizer stamps every entry with the current generation;
// InvalidatingStore bumps it after every successful tuple write/delete, so
// stale entries from earlier generations are never read again (they expire
// via TTL without needing DEL scans).
const pepGenerationKey = "inari:fga:pep:gen"

// CachedAuthorizer decorates an Authorizer with the PEP cache mandated by
// spike m1-openfga-performance: Check results are cached with a short TTL
// (1-5s, INARI_CACHE_PEP_TTL) keyed (generation, user, relation, object).
// Both allows and denies are cached (deny-spam protection).
//
// Fail-open contract: any cache error degrades to a direct Check against the
// inner authorizer, logged (sampled) and metered; requests never fail
// because the cache is down.
//
// ListObjects is deliberately NOT cached: its callers are reconcilers, not
// the per-request PEP hot path; a stale membership set is more dangerous
// than a stale single check; and the spike flags it as the slowest but least
// frequent operation. The generation-stamped key scheme makes it safe to add
// later without redesign.
type CachedAuthorizer struct {
	inner    Authorizer
	cache    cache.Cache
	backend  string
	ttl      time.Duration
	failures atomic.Int64
}

// NewCachedAuthorizer wraps inner. backend labels metrics ("memory"|"redis").
func NewCachedAuthorizer(inner Authorizer, c cache.Cache, backend string, ttl time.Duration) *CachedAuthorizer {
	return &CachedAuthorizer{inner: inner, cache: c, backend: backend, ttl: ttl}
}

func pepKey(gen, user, relation, object string) string {
	return "inari:fga:pep:" + gen + ":" + user + "|" + relation + "|" + object
}

func (a *CachedAuthorizer) Check(ctx context.Context, user, relation, object string) (bool, error) {
	start := time.Now()
	key, cacheUp := a.key(ctx, user, relation, object)
	if cacheUp {
		switch v, hit, err := a.cache.Get(ctx, key); {
		case err != nil:
			a.failOpen(ctx, metrics.OpGet, err)
		case hit:
			metrics.RecordCacheOp(ctx, metrics.CachePEP, a.backend, metrics.OpGet, metrics.ResultHit)
			allowed := v == "1"
			metrics.ObserveFGACheck(ctx, time.Since(start), checkResult(allowed, nil), true)
			return allowed, nil
		default:
			metrics.RecordCacheOp(ctx, metrics.CachePEP, a.backend, metrics.OpGet, metrics.ResultMiss)
		}
	}
	allowed, err := a.inner.Check(ctx, user, relation, object)
	metrics.ObserveFGACheck(ctx, time.Since(start), checkResult(allowed, err), false)
	if err == nil && cacheUp {
		val := "0"
		if allowed {
			val = "1"
		}
		if serr := a.cache.Set(ctx, key, val, a.ttl); serr != nil {
			a.failOpen(ctx, metrics.OpSet, serr)
		}
	}
	return allowed, err
}

// ListObjects passes through uncached (see type doc).
func (a *CachedAuthorizer) ListObjects(ctx context.Context, user, relation, objectType string) ([]string, error) {
	return a.inner.ListObjects(ctx, user, relation, objectType)
}

// key resolves the generation-stamped cache key. cacheUp=false means the
// generation read failed and the caller must bypass the cache entirely.
func (a *CachedAuthorizer) key(ctx context.Context, user, relation, object string) (string, bool) {
	gen, _, err := a.cache.Get(ctx, pepGenerationKey)
	if err != nil {
		a.failOpen(ctx, metrics.OpGet, err)
		return "", false
	}
	if gen == "" {
		gen = "0"
	}
	return pepKey(gen, user, relation, object), true
}

// failOpen logs (first failure, then every 100th to avoid log spam during a
// Redis outage) and meters a cache error. The request always continues
// against the inner authorizer.
func (a *CachedAuthorizer) failOpen(ctx context.Context, op string, err error) {
	metrics.RecordCacheOp(ctx, metrics.CachePEP, a.backend, op, metrics.ResultError)
	if n := a.failures.Add(1); n == 1 || n%100 == 0 {
		slog.Warn("authz: pep cache error, failing open to OpenFGA", "op", op, "failures", n, "error", err)
	}
}

func checkResult(allowed bool, err error) string {
	if err != nil {
		return metrics.ResultError
	}
	if allowed {
		return metrics.ResultAllowed
	}
	return metrics.ResultDenied
}

// InvalidatingStore decorates a Store so every successful tuple write/delete
// bumps the PEP cache generation, invalidating all cached Check results at
// once. One hook covers every FGA write path (the ModelV2 IAM projector and
// the separate PlatformGroupSync exception) because they all take a Store.
// A failed bump is fail-open: the write already succeeded, and TTL
// bounds staleness until the cache recovers.
type InvalidatingStore struct {
	inner         Store
	cache         cache.Cache
	backend       string
	newGeneration func() (string, error)
}

// NewInvalidatingStore wraps inner. backend labels metrics.
func NewInvalidatingStore(inner Store, c cache.Cache, backend string) *InvalidatingStore {
	return &InvalidatingStore{inner: inner, cache: c, backend: backend, newGeneration: newSemanticGenerationToken}
}

func (s *InvalidatingStore) Check(ctx context.Context, user, relation, object string) (bool, error) {
	return s.inner.Check(ctx, user, relation, object)
}

func (s *InvalidatingStore) ListObjects(ctx context.Context, user, relation, objectType string) ([]string, error) {
	return s.inner.ListObjects(ctx, user, relation, objectType)
}

func (s *InvalidatingStore) ReadTuples(ctx context.Context, object, relation string) ([]Tuple, error) {
	return s.inner.ReadTuples(ctx, object, relation)
}

func (s *InvalidatingStore) ReadAllTuples(ctx context.Context) ([]Tuple, error) {
	if snapshot, ok := s.inner.(interface {
		ReadAllTuples(context.Context) ([]Tuple, error)
	}); ok {
		return snapshot.ReadAllTuples(ctx)
	}
	return nil, fmt.Errorf("authz: full tuple snapshot is not supported by %T", s.inner)
}

func (s *InvalidatingStore) WriteTuples(ctx context.Context, tuples []Tuple) error {
	if err := s.inner.WriteTuples(ctx, tuples); err != nil {
		return err
	}
	s.bump(ctx)
	return nil
}

func (s *InvalidatingStore) DeleteTuples(ctx context.Context, tuples []Tuple) error {
	if err := s.inner.DeleteTuples(ctx, tuples); err != nil {
		return err
	}
	s.bump(ctx)
	return nil
}

func (s *InvalidatingStore) bump(ctx context.Context) {
	s.bumpScope(ctx, pepGenerationKey)
}

func (s *InvalidatingStore) bumpScope(ctx context.Context, key string) {
	if _, err := s.cache.Increment(ctx, key); err != nil {
		metrics.RecordCacheOp(ctx, metrics.CachePEP, s.backend, metrics.OpIncrement, metrics.ResultError)
		slog.Warn("authz: pep cache invalidation failed (fail-open; TTL bounds staleness)", "error", err)
		return
	}
	metrics.RecordInvalidation(ctx, metrics.CachePEP)
}

const platformBreakGlassGenerationKey = "inari:fga:pep:v2:gen:platform-break-glass"

const (
	semanticGenerationTokenPrefix = "r_"
	semanticGenerationTokenBytes  = 32
)

func newSemanticGenerationToken() (string, error) {
	var random [semanticGenerationTokenBytes]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("authz: generate semantic generation token: %w", err)
	}
	return semanticGenerationTokenPrefix + base64.RawURLEncoding.EncodeToString(random[:]), nil
}

func generateSemanticGeneration(generator func() (string, error)) (string, error) {
	if generator != nil {
		return generator()
	}
	return newSemanticGenerationToken()
}

func isSemanticGenerationToken(token string) bool {
	if len(token) != len(semanticGenerationTokenPrefix)+base64.RawURLEncoding.EncodedLen(semanticGenerationTokenBytes) || !strings.HasPrefix(token, semanticGenerationTokenPrefix) {
		return false
	}
	encoded := strings.TrimPrefix(token, semanticGenerationTokenPrefix)
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	return err == nil && len(decoded) == semanticGenerationTokenBytes && base64.RawURLEncoding.EncodeToString(decoded) == encoded
}

// CachedSemanticAuthorizer caches ordinary semantic Check decisions by organization.
// BatchCheck always delegates directly and never touches the cache.
type CachedSemanticAuthorizer struct {
	inner         SemanticAuthorizer
	cache         cache.Cache
	backend       string
	ttl           time.Duration
	newGeneration func() (string, error)
	failures      atomic.Int64
}

func NewCachedSemanticAuthorizer(inner SemanticAuthorizer, c cache.Cache, backend string, ttl time.Duration) *CachedSemanticAuthorizer {
	return &CachedSemanticAuthorizer{inner: inner, cache: c, backend: backend, ttl: ttl, newGeneration: newSemanticGenerationToken}
}

func (a *CachedSemanticAuthorizer) Check(ctx context.Context, request CheckRequest) (bool, error) {
	tuple, err := canonicalSemanticCheckTuple(request)
	if err != nil {
		return false, err
	}
	if a == nil || a.inner == nil {
		return false, fmt.Errorf("authz: cached semantic authorizer is not configured")
	}
	start := time.Now()
	key, cacheUp := a.key(ctx, request, tuple)
	if cacheUp {
		switch value, hit, err := a.cache.Get(ctx, key); {
		case err != nil:
			a.failOpen(ctx, metrics.OpGet, err)
		case hit:
			metrics.RecordCacheOp(ctx, metrics.CachePEP, a.backend, metrics.OpGet, metrics.ResultHit)
			allowed := value == "1"
			metrics.ObserveFGACheck(ctx, time.Since(start), checkResult(allowed, nil), true)
			return allowed, nil
		default:
			metrics.RecordCacheOp(ctx, metrics.CachePEP, a.backend, metrics.OpGet, metrics.ResultMiss)
		}
	}
	allowed, err := a.inner.Check(ctx, request)
	metrics.ObserveFGACheck(ctx, time.Since(start), checkResult(allowed, err), false)
	if err == nil && cacheUp {
		value := "0"
		if allowed {
			value = "1"
		}
		if setErr := a.cache.Set(ctx, key, value, a.ttl); setErr != nil {
			a.failOpen(ctx, metrics.OpSet, setErr)
		}
	}
	return allowed, err
}

func (a *CachedSemanticAuthorizer) BatchCheck(ctx context.Context, request BatchCheckRequest) ([]BatchCheckDecision, error) {
	if a == nil || a.inner == nil {
		return nil, fmt.Errorf("authz: cached semantic authorizer is not configured")
	}
	return a.inner.BatchCheck(ctx, request)
}

func (a *CachedSemanticAuthorizer) key(ctx context.Context, request CheckRequest, tuple semanticCheckTuple) (string, bool) {
	if a.cache == nil {
		return "", false
	}
	generation, ok := a.generation(ctx, request.OrgID)
	if !ok {
		return "", false
	}
	preimage := strings.Join([]string{
		"v1", string(request.OrgID), generation, tuple.user, string(request.Action), tuple.relation, tuple.object,
	}, "\x00")
	digest := sha256.Sum256([]byte(preimage))
	key := "inari:fga:pep:v2:decision:org:" + organizationScope(request.OrgID) + ":" + generation + ":" + fmt.Sprintf("%x", digest)
	return key, true
}

func (a *CachedSemanticAuthorizer) generation(ctx context.Context, orgID OrgID) (string, bool) {
	key := organizationGenerationKey(orgID)
	generation, hit, err := a.cache.Get(ctx, key)
	if err != nil {
		a.failOpen(ctx, metrics.OpGet, err)
		return "", false
	}
	if hit && isSemanticGenerationToken(generation) {
		return generation, true
	}
	generation, err = generateSemanticGeneration(a.newGeneration)
	if err != nil {
		a.failOpen(ctx, metrics.OpSet, err)
		return "", false
	}
	if err := a.cache.Set(ctx, key, generation, 0); err != nil {
		a.failOpen(ctx, metrics.OpSet, err)
		return "", false
	}
	return generation, true
}

func (a *CachedSemanticAuthorizer) failOpen(ctx context.Context, op string, err error) {
	metrics.RecordCacheOp(ctx, metrics.CachePEP, a.backend, op, metrics.ResultError)
	if count := a.failures.Add(1); count == 1 || count%100 == 0 {
		slog.Warn("authz: semantic pep cache error, failing open to OpenFGA", "op", op, "failures", count, "error", err)
	}
}

func organizationScope(orgID OrgID) string {
	return base64.RawURLEncoding.EncodeToString([]byte(orgID))
}

func organizationGenerationKey(orgID OrgID) string {
	return "inari:fga:pep:v2:gen:org:" + organizationScope(orgID)
}

func (s *InvalidatingStore) rotateGeneration(ctx context.Context, key string) {
	generation, err := generateSemanticGeneration(s.newGeneration)
	if err == nil {
		err = s.cache.Set(ctx, key, generation, 0)
	}
	if err != nil {
		metrics.RecordCacheOp(ctx, metrics.CachePEP, s.backend, metrics.OpSet, metrics.ResultError)
		slog.Warn("authz: semantic pep cache invalidation failed (fail-open; TTL bounds staleness)", "error", err)
		return
	}
	metrics.RecordInvalidation(ctx, metrics.CachePEP)
}

// WriteTuplesForOrganization writes one V2 organization batch and invalidates only that organization.
func (s *InvalidatingStore) WriteTuplesForOrganization(ctx context.Context, orgID OrgID, tuples []Tuple) error {
	return s.writeOrganization(ctx, orgID, tuples, false)
}

// DeleteTuplesForOrganization deletes one V2 organization batch and invalidates only that organization.
func (s *InvalidatingStore) DeleteTuplesForOrganization(ctx context.Context, orgID OrgID, tuples []Tuple) error {
	return s.writeOrganization(ctx, orgID, tuples, true)
}

func (s *InvalidatingStore) writeOrganization(ctx context.Context, orgID OrgID, tuples []Tuple, delete bool) error {
	if err := validateOrganizationID(string(orgID)); err != nil {
		return err
	}
	if s == nil {
		return fmt.Errorf("authz: scoped V2 writer release metadata is unavailable")
	}
	if err := requireModelV2(s.inner); err != nil {
		return err
	}
	if len(tuples) == 0 {
		return nil
	}
	var err error
	if delete {
		err = s.inner.DeleteTuples(ctx, tuples)
	} else {
		err = s.inner.WriteTuples(ctx, tuples)
	}
	if err != nil {
		return err
	}
	s.rotateGeneration(ctx, organizationGenerationKey(orgID))
	return nil
}

// WritePlatformBreakGlassTuples writes reserved V2 break-glass tuples independently of tenant scopes.
func (s *InvalidatingStore) WritePlatformBreakGlassTuples(ctx context.Context, tuples []Tuple) error {
	return s.writePlatformBreakGlass(ctx, tuples, false)
}

// DeletePlatformBreakGlassTuples deletes reserved V2 break-glass tuples independently of tenant scopes.
func (s *InvalidatingStore) DeletePlatformBreakGlassTuples(ctx context.Context, tuples []Tuple) error {
	return s.writePlatformBreakGlass(ctx, tuples, true)
}

func (s *InvalidatingStore) writePlatformBreakGlass(ctx context.Context, tuples []Tuple, delete bool) error {
	if s == nil {
		return fmt.Errorf("authz: scoped V2 writer release metadata is unavailable")
	}
	if err := requireModelV2(s.inner); err != nil {
		return err
	}
	if len(tuples) == 0 {
		return nil
	}
	var err error
	if delete {
		err = s.inner.DeleteTuples(ctx, tuples)
	} else {
		err = s.inner.WriteTuples(ctx, tuples)
	}
	if err != nil {
		return err
	}
	s.rotateGeneration(ctx, platformBreakGlassGenerationKey)
	return nil
}

var _ SemanticAuthorizer = (*CachedSemanticAuthorizer)(nil)
