package iam

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/jackc/pgx/v5"
)

var (
	ErrNotFound                 = errors.New("iam document not found")
	ErrConflict                 = errors.New("iam document conflict")
	ErrStaleRevision            = errors.New("iam policy-set revision is stale")
	ErrDefaultReadOnly          = errors.New("iam default documents are read-only")
	ErrInvalidReference         = errors.New("iam reference is invalid")
	ErrInactiveSubject          = errors.New("iam subject is inactive")
	ErrImmutableVersion         = errors.New("iam versions are immutable")
	ErrProjectionLockLost       = errors.New("iam projection lock is lost")
	ErrResourceResolverRequired = errors.New("iam resource resolver is required")
	ErrResourceResolution       = errors.New("iam resource resolution failed")
)

// Store persists organization-scoped IAM desired state.
type Store struct {
	database *db.DB
}

func NewStore(database *db.DB) *Store { return &Store{database: database} }

// EnsureOrganization initializes revision/status roots without wiring runtime writers.
func (s *Store) EnsureOrganization(ctx context.Context, q db.Querier, orgID string) error {
	if _, err := organizationToken(orgID); err != nil {
		return err
	}
	if _, err := q.Exec(ctx, `INSERT INTO iam_policy_sets(org_id) VALUES ($1) ON CONFLICT (org_id) DO NOTHING`, orgID); err != nil {
		return err
	}
	_, err := q.Exec(ctx, `INSERT INTO iam_projection_status(org_id) VALUES ($1) ON CONFLICT (org_id) DO NOTHING`, orgID)
	return err
}

// ApplyBundle atomically applies custom organization-owned documents.
func (s *Store) ApplyBundle(ctx context.Context, bundle Bundle, options ApplyOptions) (ApplyResult, error) {
	return s.apply(ctx, bundle, options, OriginCustom, OwnershipOrganization)
}

// ApplyPlatformResourcePolicy uses the distinct server-controlled platform ownership path.
func (s *Store) ApplyPlatformResourcePolicy(ctx context.Context, policy ResourcePolicy, options ApplyOptions) (ApplyResult, error) {
	return s.apply(ctx, Bundle{ResourcePolicies: []ResourcePolicy{policy}}, options, OriginCustom, OwnershipPlatform)
}

func (s *Store) apply(ctx context.Context, bundle Bundle, options ApplyOptions, origin Origin, ownership ResourceOwnership) (ApplyResult, error) {
	var result ApplyResult
	err := s.withTx(ctx, func(tx pgx.Tx) error {
		var err error
		result, err = s.applyBundle(ctx, tx, bundle, options, origin, ownership)
		return err
	})
	return result, err
}

func (s *Store) applyBundle(ctx context.Context, q db.Querier, bundle Bundle, options ApplyOptions, origin Origin, ownership ResourceOwnership) (ApplyResult, error) {
	orgID, err := prepareBundle(&bundle)
	if err != nil {
		return ApplyResult{}, err
	}
	revision, err := lockPolicySet(ctx, q, orgID)
	if err != nil {
		return ApplyResult{}, err
	}
	if revision != options.ExpectedRevision {
		return ApplyResult{}, fmt.Errorf("%w: expected %d, current %d", ErrStaleRevision, options.ExpectedRevision, revision)
	}
	policyResolutions := map[string]resolvedDocument{}
	for _, policy := range bundle.Policies {
		resolution, err := resolveIdentityPolicy(ctx, options.Resolver, policy)
		if err != nil {
			return ApplyResult{}, err
		}
		policyResolutions[policy.Name] = resolution
	}
	resourceResolutions := map[string]resolvedDocument{}
	for _, policy := range bundle.ResourcePolicies {
		resolution, err := resolvePublicationPolicy(ctx, options.Resolver, policy)
		if err != nil {
			return ApplyResult{}, err
		}
		resourceResolutions[policy.Name] = resolution
	}
	for _, policy := range bundle.Policies {
		if _, err := upsertPolicy(ctx, q, policy, origin, options, policyResolutions[policy.Name]); err != nil {
			return ApplyResult{}, err
		}
	}
	for _, role := range bundle.Roles {
		if err := upsertRole(ctx, q, role, origin, options); err != nil {
			return ApplyResult{}, err
		}
	}
	for _, binding := range bundle.RoleBindings {
		if err := upsertRoleBinding(ctx, q, binding, origin, options); err != nil {
			return ApplyResult{}, err
		}
	}
	for _, policy := range bundle.ResourcePolicies {
		if err := upsertResourcePolicy(ctx, q, policy, origin, ownership, options, resourceResolutions[policy.Name]); err != nil {
			return ApplyResult{}, err
		}
	}
	return bumpRevision(ctx, q, orgID, bundle, combineDocumentResolutions(policyResolutions, resourceResolutions))
}

// SeedDefaults composes default seeding into the caller's transaction.
func (s *Store) SeedDefaults(ctx context.Context, q db.Querier, orgID string, resolver ResourceResolver) (ApplyResult, error) {
	if err := s.EnsureOrganization(ctx, q, orgID); err != nil {
		return ApplyResult{}, err
	}
	var defaults, total int
	var revision int64
	err := q.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM iam_policies WHERE org_id=$1 AND origin='default') +
		(SELECT count(*) FROM iam_roles WHERE org_id=$1 AND origin='default') +
		(SELECT count(*) FROM iam_role_bindings WHERE org_id=$1 AND origin='default') +
		(SELECT count(*) FROM iam_resource_policies WHERE org_id=$1 AND origin='default'),
		(SELECT count(*) FROM iam_policies WHERE org_id=$1) +
		(SELECT count(*) FROM iam_roles WHERE org_id=$1) +
		(SELECT count(*) FROM iam_role_bindings WHERE org_id=$1) +
		(SELECT count(*) FROM iam_resource_policies WHERE org_id=$1),
		(SELECT revision FROM iam_policy_sets WHERE org_id=$1)`, orgID).Scan(&defaults, &total, &revision)
	if err != nil {
		return ApplyResult{}, err
	}
	if total > 0 {
		if defaults == 43 && total == 43 {
			return ApplyResult{Revision: revision}, nil
		}
		return ApplyResult{}, fmt.Errorf("%w: organization has existing IAM documents", ErrConflict)
	}
	library, err := DefaultDefinitions(orgID)
	if err != nil {
		return ApplyResult{}, err
	}
	bundle := Bundle{Policies: library.Policies, Roles: library.Roles, RoleBindings: library.RoleBindings, ResourcePolicies: library.ResourcePolicies}
	return s.applyBundle(ctx, q, bundle, ApplyOptions{ExpectedRevision: revision, Actor: "system", Source: "seed", Resolver: resolver}, OriginDefault, OwnershipOrganization)
}

// SeedDefaultsAtomic seeds defaults in its own transaction.
func (s *Store) SeedDefaultsAtomic(ctx context.Context, orgID string, resolver ResourceResolver) (ApplyResult, error) {
	var result ApplyResult
	err := s.withTx(ctx, func(tx pgx.Tx) error {
		var err error
		result, err = s.SeedDefaults(ctx, tx, orgID, resolver)
		return err
	})
	return result, err
}

func prepareBundle(bundle *Bundle) (string, error) {
	orgID := ""
	total := 0
	seen := map[string]struct{}{}
	checkOrg := func(candidate string) error {
		if orgID == "" {
			orgID = candidate
		}
		if candidate != orgID {
			return &ValidationError{Field: "orgId", Code: "cross_organization", Message: "bundle cannot span organizations"}
		}
		return nil
	}
	unique := func(kind, name string) error {
		key := kind + "\x00" + name
		if _, exists := seen[key]; exists {
			return fmt.Errorf("%w: duplicate %s %s", ErrConflict, kind, name)
		}
		seen[key] = struct{}{}
		return nil
	}
	for index := range bundle.Policies {
		policy := &bundle.Policies[index]
		canonicalPolicy(policy)
		if err := ValidatePolicy(*policy); err != nil {
			return "", err
		}
		if err := checkOrg(policy.OrgID); err != nil {
			return "", err
		}
		if err := unique("Policy", policy.Name); err != nil {
			return "", err
		}
		total++
	}
	for index := range bundle.Roles {
		role := &bundle.Roles[index]
		sort.Strings(role.PolicyRefs)
		if err := ValidateRole(*role); err != nil {
			return "", err
		}
		if err := checkOrg(role.OrgID); err != nil {
			return "", err
		}
		if err := unique("Role", role.Name); err != nil {
			return "", err
		}
		total++
	}
	for index := range bundle.RoleBindings {
		binding := &bundle.RoleBindings[index]
		sort.Slice(binding.Subjects, func(i, j int) bool {
			if binding.Subjects[i].Kind != binding.Subjects[j].Kind {
				return binding.Subjects[i].Kind < binding.Subjects[j].Kind
			}
			return binding.Subjects[i].Name < binding.Subjects[j].Name
		})
		if err := ValidateRoleBinding(*binding); err != nil {
			return "", err
		}
		if err := checkOrg(binding.OrgID); err != nil {
			return "", err
		}
		if err := unique("RoleBinding", binding.Name); err != nil {
			return "", err
		}
		total++
	}
	for index := range bundle.ResourcePolicies {
		policy := &bundle.ResourcePolicies[index]
		canonicalResourcePolicy(policy)
		if err := ValidateResourcePolicy(*policy); err != nil {
			return "", err
		}
		if err := checkOrg(policy.OrgID); err != nil {
			return "", err
		}
		if err := unique("ResourcePolicy", policy.Name); err != nil {
			return "", err
		}
		total++
	}
	if total == 0 {
		return "", &ValidationError{Field: "bundle", Code: "required", Message: "bundle must contain at least one document"}
	}
	return orgID, nil
}

func canonicalPolicy(policy *Policy) {
	sort.Slice(policy.Statements, func(i, j int) bool { return policy.Statements[i].Sid < policy.Statements[j].Sid })
	for index := range policy.Statements {
		sort.Strings(policy.Statements[index].Actions)
		sort.Strings(policy.Statements[index].Resources)
	}
}

func canonicalResourcePolicy(policy *ResourcePolicy) {
	sort.Slice(policy.Statements, func(i, j int) bool { return policy.Statements[i].Sid < policy.Statements[j].Sid })
	for index := range policy.Statements {
		sort.Strings(policy.Statements[index].Resources)
		sort.Strings(policy.Statements[index].ClusterIDs)
	}
}

func lockPolicySet(ctx context.Context, q db.Querier, orgID string) (int64, error) {
	var revision int64
	err := q.QueryRow(ctx, `SELECT revision FROM iam_policy_sets WHERE org_id=$1 FOR UPDATE`, orgID).Scan(&revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("%w: IAM policy set is not initialized", ErrInvalidReference)
	}
	return revision, err
}

func bumpRevision(ctx context.Context, q db.Querier, orgID string, bundle Bundle, resolutions resolvedDocument) (ApplyResult, error) {
	var revision int64
	if err := q.QueryRow(ctx, `UPDATE iam_policy_sets SET revision=revision+1,updated_at=now() WHERE org_id=$1 RETURNING revision`, orgID).Scan(&revision); err != nil {
		return ApplyResult{}, err
	}
	documentHash, err := canonicalHash(bundle)
	if err != nil {
		return ApplyResult{}, err
	}
	_, err = q.Exec(ctx, `UPDATE iam_projection_status SET desired_policy_revision=$2,
		desired_document_hash=$3,desired_selector_hash=$4,desired_publication_hash=$5,
		state='pending',last_error='',updated_at=now() WHERE org_id=$1`,
		orgID, revision, documentHash, resolutions.hash, resolutions.hash)
	return ApplyResult{Revision: revision}, err
}

type resolvedDocument struct {
	hash              string
	sourceGenerations map[string]string
}

func resolveIdentityPolicy(ctx context.Context, resolver ResourceResolver, policy Policy) (resolvedDocument, error) {
	if resolver == nil {
		return resolvedDocument{}, ErrResourceResolverRequired
	}
	var parts []string
	generations := map[string]string{}
	for _, statement := range policy.Statements {
		resolution, err := resolver.ResolveIdentityStatement(ctx, policy.OrgID, statement)
		if err != nil {
			return resolvedDocument{}, fmt.Errorf("%w: %v", ErrResourceResolution, err)
		}
		if err := validateResolution(policy.OrgID, statement.Resources, statement.ResourceSelector, resolution); err != nil {
			return resolvedDocument{}, err
		}
		parts = append(parts, statement.Sid+":"+resolution.SelectionHash)
		mergeGenerations(generations, statement.Sid, resolution.SourceGenerations)
	}
	return makeResolvedDocument(parts, generations)
}

func resolvePublicationPolicy(ctx context.Context, resolver ResourceResolver, policy ResourcePolicy) (resolvedDocument, error) {
	if resolver == nil {
		return resolvedDocument{}, ErrResourceResolverRequired
	}
	var parts []string
	generations := map[string]string{}
	for _, statement := range policy.Statements {
		resolution, err := resolver.ResolvePublicationStatement(ctx, policy.OrgID, statement)
		if err != nil {
			return resolvedDocument{}, fmt.Errorf("%w: %v", ErrResourceResolution, err)
		}
		if err := validateResolution(policy.OrgID, statement.Resources, statement.ResourceSelector, resolution); err != nil {
			return resolvedDocument{}, err
		}
		parts = append(parts, statement.Sid+":"+resolution.SelectionHash)
		mergeGenerations(generations, statement.Sid, resolution.SourceGenerations)
	}
	return makeResolvedDocument(parts, generations)
}

func validateResolution(orgID string, resources []string, selector *ResourceSelector, resolution Resolution) error {
	invalid := func(message string) error { return fmt.Errorf("%w: %s", ErrResourceResolution, message) }
	if !validContentHash(resolution.SelectionHash) {
		return invalid("resolver returned an empty or malformed selection hash")
	}
	kind := ""
	if selector != nil {
		kind = selector.ResourceType
	}
	expected := map[string]IRN{}
	for _, value := range resources {
		irn, err := ParseIRN(value)
		if err != nil {
			return invalid("stored IRN became invalid during resolution")
		}
		kind = irn.ResourceType
		if !irn.WholeType {
			expected[irn.String()] = irn
		}
	}
	seen := map[string]struct{}{}
	organization, _ := organizationToken(orgID)
	for _, resource := range resolution.Resources {
		irn, err := ParseIRN(resource.IRN)
		if err != nil || irn.WholeType || resource.ResourceType != irn.ResourceType || resource.ResourceID != irn.ResourceID || resource.Organization != organization || irn.ResourceType != kind {
			return invalid("resolver returned a non-canonical, cross-org, or wrong-kind resource")
		}
		if _, duplicate := seen[irn.String()]; duplicate {
			return invalid("resolver returned a duplicate resource")
		}
		seen[irn.String()] = struct{}{}
		if len(expected) > 0 {
			if _, ok := expected[irn.String()]; !ok {
				return invalid("resolver returned an unrequested exact resource")
			}
		}
	}
	if len(expected) > 0 && len(seen) != len(expected) {
		return invalid("resolver did not resolve every exact resource exactly once")
	}
	return nil
}

func mergeGenerations(target map[string]string, sid string, source map[string]string) {
	for key, value := range source {
		target[sid+"/"+key] = value
	}
}

func makeResolvedDocument(parts []string, generations map[string]string) (resolvedDocument, error) {
	hash, err := canonicalHash(parts)
	if err != nil {
		return resolvedDocument{}, err
	}
	return resolvedDocument{hash: hash, sourceGenerations: generations}, nil
}

func combineDocumentResolutions(policies, resources map[string]resolvedDocument) resolvedDocument {
	var parts []string
	generations := map[string]string{}
	for name, resolution := range policies {
		parts = append(parts, "Policy/"+name+":"+resolution.hash)
		mergeGenerations(generations, name, resolution.sourceGenerations)
	}
	for name, resolution := range resources {
		parts = append(parts, "ResourcePolicy/"+name+":"+resolution.hash)
		mergeGenerations(generations, name, resolution.sourceGenerations)
	}
	sort.Strings(parts)
	result, _ := makeResolvedDocument(parts, generations)
	return result
}

func canonicalHash(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func validContentHash(value string) bool {
	if len(value) != len("sha256:")+sha256.Size*2 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil
}

func defaultVersion(origin Origin) any {
	if origin == OriginDefault {
		return int64(1)
	}
	return nil
}

func checkExistingOrigin(existing Origin, requested Origin, deletedAt *time.Time) error {
	if deletedAt != nil {
		return fmt.Errorf("%w: document name is tombstoned", ErrConflict)
	}
	if existing == OriginDefault && requested != OriginDefault {
		return ErrDefaultReadOnly
	}
	if requested == OriginDefault {
		return fmt.Errorf("%w: default document already exists", ErrConflict)
	}
	return nil
}

func upsertPolicy(ctx context.Context, q db.Querier, policy Policy, origin Origin, options ApplyOptions, resolution resolvedDocument) (string, error) {
	document, _ := json.Marshal(policy)
	hash, err := canonicalHash(policy)
	if err != nil {
		return "", err
	}
	generations, _ := json.Marshal(resolution.sourceGenerations)
	var id string
	var active int64
	var existing Origin
	var deletedAt *time.Time
	err = q.QueryRow(ctx, `SELECT id,active_version,origin,deleted_at FROM iam_policies WHERE org_id=$1 AND name=$2 FOR UPDATE`, policy.OrgID, policy.Name).Scan(&id, &active, &existing, &deletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		active = 1
		if err := q.QueryRow(ctx, `INSERT INTO iam_policies(org_id,name,display_name,description,origin,default_definition_version)
			VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`, policy.OrgID, policy.Name, policy.DisplayName, policy.Description, origin, defaultVersion(origin)).Scan(&id); err != nil {
			return "", mapWriteError(err)
		}
	} else if err != nil {
		return "", err
	} else {
		if err := checkExistingOrigin(existing, origin, deletedAt); err != nil {
			return "", err
		}
		active++
	}
	if _, err := q.Exec(ctx, `INSERT INTO iam_policy_versions(org_id,policy_id,version,document,content_hash,resolution_hash,source_generations,actor,source)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, policy.OrgID, id, active, document, hash, resolution.hash, generations, options.Actor, options.Source); err != nil {
		return "", mapWriteError(err)
	}
	if active > 1 {
		_, err = q.Exec(ctx, `UPDATE iam_policies SET display_name=$3,description=$4,active_version=$5,updated_at=now() WHERE org_id=$1 AND id=$2`, policy.OrgID, id, policy.DisplayName, policy.Description, active)
		if err != nil {
			return id, mapWriteError(err)
		}
	}
	return id, nil
}

func upsertRole(ctx context.Context, q db.Querier, role Role, origin Origin, options ApplyOptions) error {
	document, _ := json.Marshal(role)
	hash, err := canonicalHash(role)
	if err != nil {
		return err
	}
	policyIDs := make([]string, len(role.PolicyRefs))
	for index, name := range role.PolicyRefs {
		id, err := lookupID(ctx, q, "iam_policies", role.OrgID, name)
		if err != nil {
			return fmt.Errorf("%w: Role %s policyRef %s", ErrInvalidReference, role.Name, name)
		}
		policyIDs[index] = id
	}
	id, version, err := upsertRoleHead(ctx, q, role, origin)
	if err != nil {
		return err
	}
	if _, err := q.Exec(ctx, `INSERT INTO iam_role_versions(org_id,role_id,version,document,content_hash,actor,source)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, role.OrgID, id, version, document, hash, options.Actor, options.Source); err != nil {
		return mapWriteError(err)
	}
	for _, policyID := range policyIDs {
		if _, err := q.Exec(ctx, `INSERT INTO iam_role_version_policy_refs(org_id,role_id,role_version,policy_id) VALUES ($1,$2,$3,$4)`, role.OrgID, id, version, policyID); err != nil {
			return mapWriteError(err)
		}
	}
	if version > 1 {
		_, err = q.Exec(ctx, `UPDATE iam_roles SET display_name=$3,description=$4,active_version=$5,updated_at=now() WHERE org_id=$1 AND id=$2`, role.OrgID, id, role.DisplayName, role.Description, version)
	}
	return mapWriteError(err)
}

func upsertRoleHead(ctx context.Context, q db.Querier, role Role, origin Origin) (string, int64, error) {
	var id string
	var version int64
	var existing Origin
	var deletedAt *time.Time
	err := q.QueryRow(ctx, `SELECT id,active_version,origin,deleted_at FROM iam_roles WHERE org_id=$1 AND name=$2 FOR UPDATE`, role.OrgID, role.Name).Scan(&id, &version, &existing, &deletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		version = 1
		err = q.QueryRow(ctx, `INSERT INTO iam_roles(org_id,name,display_name,description,origin,default_definition_version)
			VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`, role.OrgID, role.Name, role.DisplayName, role.Description, origin, defaultVersion(origin)).Scan(&id)
		return id, version, mapWriteError(err)
	}
	if err != nil {
		return "", 0, err
	}
	if err := checkExistingOrigin(existing, origin, deletedAt); err != nil {
		return "", 0, err
	}
	return id, version + 1, nil
}

func upsertRoleBinding(ctx context.Context, q db.Querier, binding RoleBinding, origin Origin, options ApplyOptions) error {
	roleID, err := lookupID(ctx, q, "iam_roles", binding.OrgID, binding.RoleRef)
	if err != nil {
		return fmt.Errorf("%w: RoleBinding %s roleRef %s", ErrInvalidReference, binding.Name, binding.RoleRef)
	}
	teamIDs := []string{}
	userIDs := []string{}
	for _, subject := range binding.Subjects {
		switch subject.Kind {
		case SubjectTeam:
			var id string
			err := q.QueryRow(ctx, `SELECT id FROM teams WHERE org_id=$1 AND name=$2 AND deleted_at IS NULL`, binding.OrgID, subject.Name).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("%w: team %s", ErrInactiveSubject, subject.Name)
			}
			if err != nil {
				return err
			}
			teamIDs = append(teamIDs, id)
		case SubjectUser:
			var exists bool
			err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization_members WHERE org_id=$1 AND user_id=$2 AND removed_at IS NULL)`, binding.OrgID, subject.Name).Scan(&exists)
			if err != nil {
				return err
			}
			if !exists {
				return fmt.Errorf("%w: user %s", ErrInactiveSubject, subject.Name)
			}
			userIDs = append(userIDs, subject.Name)
		}
	}
	document, _ := json.Marshal(binding)
	hash, _ := canonicalHash(binding)
	var id string
	var version int64
	var existing Origin
	var deletedAt *time.Time
	err = q.QueryRow(ctx, `SELECT id,active_version,origin,deleted_at FROM iam_role_bindings WHERE org_id=$1 AND name=$2 FOR UPDATE`, binding.OrgID, binding.Name).Scan(&id, &version, &existing, &deletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		version = 1
		err = q.QueryRow(ctx, `INSERT INTO iam_role_bindings(org_id,name,display_name,description,origin,default_definition_version)
			VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`, binding.OrgID, binding.Name, binding.DisplayName, binding.Description, origin, defaultVersion(origin)).Scan(&id)
	} else if err == nil {
		if err := checkExistingOrigin(existing, origin, deletedAt); err != nil {
			return err
		}
		version++
	}
	if err != nil {
		return mapWriteError(err)
	}
	if _, err := q.Exec(ctx, `INSERT INTO iam_role_binding_versions(org_id,binding_id,version,role_id,document,content_hash,actor,source)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, binding.OrgID, id, version, roleID, document, hash, options.Actor, options.Source); err != nil {
		return mapWriteError(err)
	}
	for _, teamID := range teamIDs {
		if _, err := q.Exec(ctx, `INSERT INTO iam_role_binding_version_teams(org_id,binding_id,binding_version,team_id) VALUES ($1,$2,$3,$4)`, binding.OrgID, id, version, teamID); err != nil {
			return mapWriteError(err)
		}
	}
	for _, userID := range userIDs {
		if _, err := q.Exec(ctx, `INSERT INTO iam_role_binding_version_users(org_id,binding_id,binding_version,user_id) VALUES ($1,$2,$3,$4)`, binding.OrgID, id, version, userID); err != nil {
			return mapWriteError(err)
		}
	}
	if version > 1 {
		_, err = q.Exec(ctx, `UPDATE iam_role_bindings SET display_name=$3,description=$4,active_version=$5,updated_at=now() WHERE org_id=$1 AND id=$2`, binding.OrgID, id, binding.DisplayName, binding.Description, version)
	}
	return mapWriteError(err)
}

func upsertResourcePolicy(ctx context.Context, q db.Querier, policy ResourcePolicy, origin Origin, ownership ResourceOwnership, options ApplyOptions, resolution resolvedDocument) error {
	document, _ := json.Marshal(policy)
	hash, _ := canonicalHash(policy)
	generations, _ := json.Marshal(resolution.sourceGenerations)
	var id string
	var version int64
	var existing Origin
	var existingOwnership ResourceOwnership
	var deletedAt *time.Time
	err := q.QueryRow(ctx, `SELECT id,active_version,origin,ownership,deleted_at FROM iam_resource_policies WHERE org_id=$1 AND name=$2 FOR UPDATE`, policy.OrgID, policy.Name).Scan(&id, &version, &existing, &existingOwnership, &deletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		version = 1
		err = q.QueryRow(ctx, `INSERT INTO iam_resource_policies(org_id,name,display_name,description,ownership,origin,default_definition_version)
			VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`, policy.OrgID, policy.Name, policy.DisplayName, policy.Description, ownership, origin, defaultVersion(origin)).Scan(&id)
	} else if err == nil {
		if err := checkExistingOrigin(existing, origin, deletedAt); err != nil {
			return err
		}
		if existingOwnership != ownership {
			return fmt.Errorf("%w: ResourcePolicy ownership is server-controlled", ErrConflict)
		}
		version++
	}
	if err != nil {
		return mapWriteError(err)
	}
	for _, statement := range policy.Statements {
		for _, clusterID := range statement.ClusterIDs {
			var exists bool
			if err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM clusters WHERE org_id=$1 AND id=$2)`, policy.OrgID, clusterID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return fmt.Errorf("%w: cluster %s", ErrInvalidReference, clusterID)
			}
		}
	}
	if _, err := q.Exec(ctx, `INSERT INTO iam_resource_policy_versions(org_id,resource_policy_id,version,document,content_hash,resolution_hash,source_generations,actor,source)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, policy.OrgID, id, version, document, hash, resolution.hash, generations, options.Actor, options.Source); err != nil {
		return mapWriteError(err)
	}
	for _, statement := range policy.Statements {
		for _, clusterID := range statement.ClusterIDs {
			if _, err := q.Exec(ctx, `INSERT INTO iam_resource_policy_version_clusters(org_id,resource_policy_id,resource_policy_version,cluster_id) VALUES ($1,$2,$3,$4)`, policy.OrgID, id, version, clusterID); err != nil {
				return mapWriteError(err)
			}
		}
	}
	if version > 1 {
		_, err = q.Exec(ctx, `UPDATE iam_resource_policies SET display_name=$3,description=$4,active_version=$5,updated_at=now() WHERE org_id=$1 AND id=$2`, policy.OrgID, id, policy.DisplayName, policy.Description, version)
	}
	return mapWriteError(err)
}

func lookupID(ctx context.Context, q db.Querier, table, orgID, name string) (string, error) {
	if table != "iam_policies" && table != "iam_roles" {
		return "", ErrInvalidReference
	}
	var id string
	err := q.QueryRow(ctx, `SELECT id FROM `+table+` WHERE org_id=$1 AND name=$2 AND deleted_at IS NULL`, orgID, name).Scan(&id)
	return id, err
}

func mapWriteError(err error) error {
	if err == nil {
		return nil
	}
	if db.IsUniqueViolation(err) {
		return fmt.Errorf("%w: %v", ErrConflict, err)
	}
	var sqlState interface{ SQLState() string }
	if errors.As(err, &sqlState) {
		switch sqlState.SQLState() {
		case "23503", "23514":
			return fmt.Errorf("%w: %v", ErrInvalidReference, err)
		case "P0001":
			return fmt.Errorf("%w: %v", ErrImmutableVersion, err)
		}
	}
	return err
}

func (s *Store) GetPolicy(ctx context.Context, orgID, name string) (StoredPolicy, error) {
	var result StoredPolicy
	var document []byte
	var origin string
	err := s.database.Pool.QueryRow(ctx, `SELECT h.id,v.document,h.origin,COALESCE(h.default_definition_version,0),h.active_version,
		v.content_hash,v.resolution_hash,h.created_at,h.updated_at,h.deleted_at
		FROM iam_policies h JOIN iam_policy_versions v ON v.org_id=h.org_id AND v.policy_id=h.id AND v.version=h.active_version
		WHERE h.org_id=$1 AND h.name=$2 AND h.deleted_at IS NULL`, orgID, name).
		Scan(&result.ID, &document, &origin, &result.DefaultDefinitionVersion, &result.ActiveVersion, &result.ContentHash, &result.ResolutionHash, &result.CreatedAt, &result.UpdatedAt, &result.DeletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	result.Origin = Origin(origin)
	return result, json.Unmarshal(document, &result.Policy)
}

func (s *Store) GetRole(ctx context.Context, orgID, name string) (StoredRole, error) {
	var result StoredRole
	var document []byte
	var origin string
	err := s.database.Pool.QueryRow(ctx, `SELECT h.id,v.document,h.origin,COALESCE(h.default_definition_version,0),h.active_version,
		v.content_hash,h.created_at,h.updated_at,h.deleted_at
		FROM iam_roles h JOIN iam_role_versions v ON v.org_id=h.org_id AND v.role_id=h.id AND v.version=h.active_version
		WHERE h.org_id=$1 AND h.name=$2 AND h.deleted_at IS NULL`, orgID, name).
		Scan(&result.ID, &document, &origin, &result.DefaultDefinitionVersion, &result.ActiveVersion, &result.ContentHash, &result.CreatedAt, &result.UpdatedAt, &result.DeletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	result.Origin = Origin(origin)
	return result, json.Unmarshal(document, &result.Role)
}

func (s *Store) GetRoleBinding(ctx context.Context, orgID, name string) (StoredRoleBinding, error) {
	var result StoredRoleBinding
	var document []byte
	var origin string
	err := s.database.Pool.QueryRow(ctx, `SELECT h.id,v.document,h.origin,COALESCE(h.default_definition_version,0),h.active_version,h.active,
		v.content_hash,h.created_at,h.updated_at,h.deleted_at
		FROM iam_role_bindings h JOIN iam_role_binding_versions v ON v.org_id=h.org_id AND v.binding_id=h.id AND v.version=h.active_version
		WHERE h.org_id=$1 AND h.name=$2 AND h.deleted_at IS NULL`, orgID, name).
		Scan(&result.ID, &document, &origin, &result.DefaultDefinitionVersion, &result.ActiveVersion, &result.Active, &result.ContentHash, &result.CreatedAt, &result.UpdatedAt, &result.DeletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	result.Origin = Origin(origin)
	return result, json.Unmarshal(document, &result.Binding)
}

func (s *Store) GetResourcePolicy(ctx context.Context, orgID, name string) (StoredResourcePolicy, error) {
	var result StoredResourcePolicy
	var document []byte
	var origin, ownership string
	err := s.database.Pool.QueryRow(ctx, `SELECT h.id,v.document,h.ownership,h.origin,COALESCE(h.default_definition_version,0),h.active_version,
		v.content_hash,v.resolution_hash,h.created_at,h.updated_at,h.deleted_at
		FROM iam_resource_policies h JOIN iam_resource_policy_versions v ON v.org_id=h.org_id AND v.resource_policy_id=h.id AND v.version=h.active_version
		WHERE h.org_id=$1 AND h.name=$2 AND h.deleted_at IS NULL`, orgID, name).
		Scan(&result.ID, &document, &ownership, &origin, &result.DefaultDefinitionVersion, &result.ActiveVersion, &result.ContentHash, &result.ResolutionHash, &result.CreatedAt, &result.UpdatedAt, &result.DeletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	result.Origin = Origin(origin)
	result.Ownership = ResourceOwnership(ownership)
	return result, json.Unmarshal(document, &result.Policy)
}

func (s *Store) DeletePolicy(ctx context.Context, orgID, name string, expectedRevision int64) (ApplyResult, error) {
	return s.deleteDocument(ctx, orgID, name, expectedRevision, "iam_policies")
}
func (s *Store) DeleteRole(ctx context.Context, orgID, name string, expectedRevision int64) (ApplyResult, error) {
	return s.deleteDocument(ctx, orgID, name, expectedRevision, "iam_roles")
}
func (s *Store) DeleteRoleBinding(ctx context.Context, orgID, name string, expectedRevision int64) (ApplyResult, error) {
	return s.deleteDocument(ctx, orgID, name, expectedRevision, "iam_role_bindings")
}
func (s *Store) DeleteResourcePolicy(ctx context.Context, orgID, name string, expectedRevision int64) (ApplyResult, error) {
	return s.deleteDocument(ctx, orgID, name, expectedRevision, "iam_resource_policies")
}

func (s *Store) deleteDocument(ctx context.Context, orgID, name string, expectedRevision int64, table string) (ApplyResult, error) {
	var result ApplyResult
	err := s.withTx(ctx, func(tx pgx.Tx) error {
		if _, err := lockPolicySet(ctx, tx, orgID); err != nil {
			return err
		}
		var current int64
		if err := tx.QueryRow(ctx, `SELECT revision FROM iam_policy_sets WHERE org_id=$1`, orgID).Scan(&current); err != nil {
			return err
		}
		if current != expectedRevision {
			return ErrStaleRevision
		}
		var id, origin string
		var deletedAt *time.Time
		query := `SELECT id,origin,deleted_at FROM ` + table + ` WHERE org_id=$1 AND name=$2 FOR UPDATE`
		if err := tx.QueryRow(ctx, query, orgID, name).Scan(&id, &origin, &deletedAt); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if origin == string(OriginDefault) {
			return ErrDefaultReadOnly
		}
		if deletedAt != nil {
			return ErrNotFound
		}
		if table == "iam_policies" {
			var referenced bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM iam_role_version_policy_refs r
				JOIN iam_roles h ON h.org_id=r.org_id AND h.id=r.role_id AND h.active_version=r.role_version AND h.deleted_at IS NULL
				WHERE r.org_id=$1 AND r.policy_id=$2)`, orgID, id).Scan(&referenced); err != nil {
				return err
			}
			if referenced {
				return fmt.Errorf("%w: Policy is referenced by an active Role version", ErrConflict)
			}
		}
		if table == "iam_roles" {
			var referenced bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM iam_role_binding_versions v
				JOIN iam_role_bindings h ON h.org_id=v.org_id AND h.id=v.binding_id AND h.active_version=v.version AND h.deleted_at IS NULL AND h.active
				WHERE v.org_id=$1 AND v.role_id=$2)`, orgID, id).Scan(&referenced); err != nil {
				return err
			}
			if referenced {
				return fmt.Errorf("%w: Role is referenced by an active RoleBinding", ErrConflict)
			}
		}
		if table == "iam_resource_policies" {
			var ownership string
			if err := tx.QueryRow(ctx, `SELECT ownership FROM iam_resource_policies WHERE org_id=$1 AND id=$2`, orgID, id).Scan(&ownership); err != nil {
				return err
			}
			if ownership != string(OwnershipOrganization) {
				return fmt.Errorf("%w: platform ResourcePolicies require the platform path", ErrConflict)
			}
		}
		update := `UPDATE ` + table + ` SET deleted_at=now(),updated_at=now() WHERE org_id=$1 AND id=$2`
		if table == "iam_role_bindings" {
			update = `UPDATE iam_role_bindings SET deleted_at=now(),active=false,deactivated_at=now(),updated_at=now() WHERE org_id=$1 AND id=$2`
		}
		if _, err := tx.Exec(ctx, update, orgID, id); err != nil {
			return err
		}
		var err error
		result, err = bumpRevision(ctx, tx, orgID, Bundle{}, resolvedDocument{})
		return err
	})
	return result, err
}

func (s *Store) withTx(ctx context.Context, fn func(pgx.Tx) error) error {
	return s.database.WithTx(ctx, fn)
}
