package iam

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/7K-Inari/inari-server/internal/authz"
)

var (
	// ErrCompilerLimit identifies bounded pure expansion failures.
	ErrCompilerLimit = errors.New("iam compiler work limit exceeded")
	// ErrInvalidCompilation identifies inconsistent snapshots or attestations.
	ErrInvalidCompilation = errors.New("iam compiler input is invalid")
)

// CompilerLimits bounds pure organization expansion.
type CompilerLimits struct {
	MaxRelationships int
	MaxDependencies  int
	MaxWork          int
}

const (
	maxCompilerRelationships = 1000000
	maxCompilerDependencies  = 250000
	maxCompilerWork          = 2000000
)

// DefaultCompilerLimits returns hard platform safety caps.
func DefaultCompilerLimits() CompilerLimits {
	return CompilerLimits{MaxRelationships: 100000, MaxDependencies: 50000, MaxWork: 250000}
}

// Compiler deterministically compiles resolved organization state.
type Compiler struct {
	limits CompilerLimits
}

// NewCompiler constructs a bounded pure compiler.
func NewCompiler(limits CompilerLimits) (*Compiler, error) {
	if limits.MaxRelationships <= 0 || limits.MaxRelationships > maxCompilerRelationships ||
		limits.MaxDependencies <= 0 || limits.MaxDependencies > maxCompilerDependencies ||
		limits.MaxWork <= 0 || limits.MaxWork > maxCompilerWork {
		return nil, fmt.Errorf("iam compiler limits must be positive and within platform caps: %+v", limits)
	}
	return &Compiler{limits: limits}, nil
}

// ResolvedOrganization separates inventory I/O from pure compilation.
type ResolvedOrganization struct {
	Snapshot               OrganizationSnapshot
	Subjects               SubjectSnapshot
	StructuralParents      []ResourceAttestation
	IdentityResolutions    map[string]StatementResolution
	PublicationResolutions map[string]StatementResolution
}

// CompilerResolver is the detailed read-only seam used by Compile.
type CompilerResolver interface {
	ResolveIdentitySelection(ctx context.Context, orgID string, statement Statement) (StatementResolution, error)
	ResolvePublicationSelection(ctx context.Context, orgID string, statement ResourcePolicyStatement) (StatementResolution, error)
	LoadSubjectSnapshot(ctx context.Context, orgID string) (SubjectSnapshot, error)
	LoadStructuralParents(ctx context.Context, orgID string) ([]ResourceAttestation, error)
}

// StatementProvenance identifies one complete identity composition chain.
type StatementProvenance struct {
	RoleBinding        string `json:"roleBinding"`
	RoleBindingVersion int64  `json:"roleBindingVersion"`
	Role               string `json:"role"`
	RoleVersion        int64  `json:"roleVersion"`
	Policy             string `json:"policy"`
	PolicyVersion      int64  `json:"policyVersion"`
	Sid                string `json:"sid"`
	Effect             Effect `json:"effect"`
	Action             string `json:"action"`
	ResourceIRN        string `json:"resourceIrn"`
	SelectionHash      string `json:"selectionHash"`
}

// RelationshipProvenance retains provenance even when tuples deduplicate.
type RelationshipProvenance struct {
	Relationship authz.Tuple         `json:"relationship"`
	Subject      string              `json:"subject"`
	Chain        StatementProvenance `json:"chain"`
}

// Dependency records active downstream impact for a Policy and Role.
type Dependency struct {
	Policy             string   `json:"policy"`
	PolicyVersion      int64    `json:"policyVersion"`
	Role               string   `json:"role"`
	RoleVersion        int64    `json:"roleVersion"`
	RoleBinding        string   `json:"roleBinding"`
	RoleBindingVersion int64    `json:"roleBindingVersion"`
	Subjects           []string `json:"subjects"`
}

// Compilation is the complete compiler-owned desired relationship input.
type Compilation struct {
	OrgID             string                   `json:"orgId"`
	Revision          int64                    `json:"revision"`
	Relationships     []authz.Tuple            `json:"relationships"`
	Provenance        []RelationshipProvenance `json:"provenance"`
	Dependencies      []Dependency             `json:"dependencies"`
	Publications      []PublicationDecision    `json:"publications"`
	StructuralParents []ResourceAttestation    `json:"structuralParents,omitempty"`
	DocumentHash      string                   `json:"documentHash"`
	ResourceHash      string                   `json:"resourceHash"`
	SelectorHash      string                   `json:"selectorHash"`
	PublicationHash   string                   `json:"publicationHash"`
	SourceGenerations map[string]string        `json:"sourceGenerations"`
}

// ProjectionChanges is a retract-before-grant diff over compiler-owned facts.
type ProjectionChanges struct {
	Retract []authz.Tuple `json:"retract"`
	Grant   []authz.Tuple `json:"grant"`
}

// Compile resolves one snapshot and then invokes the pure core.
func (c *Compiler) Compile(ctx context.Context, snapshot OrganizationSnapshot, resolver CompilerResolver) (Compilation, error) {
	if resolver == nil {
		return Compilation{}, errors.New("iam compiler resource resolver is required")
	}
	if err := c.checkSnapshotBudget(snapshot); err != nil {
		return Compilation{}, err
	}
	if _, err := activeBindings(snapshot); err != nil {
		return Compilation{}, err
	}
	input := ResolvedOrganization{
		Snapshot:               snapshot,
		IdentityResolutions:    map[string]StatementResolution{},
		PublicationResolutions: map[string]StatementResolution{},
	}
	subjects, err := resolver.LoadSubjectSnapshot(ctx, snapshot.OrgID)
	if err != nil {
		return Compilation{}, err
	}
	if err := validateSubjectSnapshot(subjects); err != nil {
		return Compilation{}, err
	}
	input.Subjects = subjects
	structural, err := resolver.LoadStructuralParents(ctx, snapshot.OrgID)
	if err != nil {
		return Compilation{}, fmt.Errorf("load structural parents: %w", err)
	}
	input.StructuralParents = structural
	for _, stored := range snapshot.Policies {
		if stored.DeletedAt != nil {
			continue
		}
		for _, statement := range stored.Policy.Statements {
			resolution, err := resolver.ResolveIdentitySelection(ctx, snapshot.OrgID, statement)
			if err != nil {
				return Compilation{}, fmt.Errorf("resolve Policy %s statement %s: %w", stored.Policy.Name, statement.Sid, err)
			}
			input.IdentityResolutions[identityResolutionKey(stored.Policy.Name, statement.Sid)] = resolution
		}
	}
	for _, stored := range snapshot.ResourcePolicies {
		if stored.DeletedAt != nil {
			continue
		}
		for _, statement := range stored.Policy.Statements {
			resolution, err := resolver.ResolvePublicationSelection(ctx, snapshot.OrgID, statement)
			if err != nil {
				return Compilation{}, fmt.Errorf("resolve ResourcePolicy %s statement %s: %w", stored.Policy.Name, statement.Sid, err)
			}
			input.PublicationResolutions[publicationResolutionKey(stored.Policy.Name, statement.Sid)] = resolution
		}
	}
	return c.CompileResolved(input)
}

// CompileResolved performs deterministic compilation without I/O.
func (c *Compiler) CompileResolved(input ResolvedOrganization) (Compilation, error) {
	if c == nil {
		return Compilation{}, errors.New("iam compiler is not configured")
	}
	if _, err := organizationToken(input.Snapshot.OrgID); err != nil {
		return Compilation{}, err
	}
	if err := c.checkSnapshotBudget(input.Snapshot); err != nil {
		return Compilation{}, err
	}
	if err := validateSubjectSnapshot(input.Subjects); err != nil {
		return Compilation{}, err
	}
	builder := compilationBuilder{
		compiler: c, input: input,
		tuples: map[authz.Tuple]struct{}{}, provenance: map[RelationshipProvenance]struct{}{},
		dependencies: map[string]dependencyAccumulator{}, resources: map[string]ResourceAttestation{},
		publications: map[publicationKey]*PublicationDecision{},
		structural:   map[string]ResourceAttestation{},
		selections:   map[string]string{}, generations: map[string]string{},
	}
	if err := builder.compileIdentity(); err != nil {
		return Compilation{}, err
	}
	if err := builder.compileStructuralParents(); err != nil {
		return Compilation{}, err
	}
	if err := builder.compilePublications(); err != nil {
		return Compilation{}, err
	}
	return builder.finish()
}

func (c *Compiler) checkSnapshotBudget(snapshot OrganizationSnapshot) error {
	work := 0
	add := func(amount int) error {
		work += amount
		if work > c.limits.MaxWork {
			return fmt.Errorf("%w: snapshot inputs exceed %d", ErrCompilerLimit, c.limits.MaxWork)
		}
		return nil
	}
	for _, stored := range snapshot.Policies {
		if err := add(1 + len(stored.Policy.Statements)); err != nil {
			return err
		}
		for _, statement := range stored.Policy.Statements {
			if err := add(len(statement.Actions) + len(statement.Resources)); err != nil {
				return err
			}
		}
	}
	for _, stored := range snapshot.Roles {
		if err := add(1 + len(stored.Role.PolicyRefs)); err != nil {
			return err
		}
	}
	for _, stored := range snapshot.RoleBindings {
		if err := add(1 + len(stored.Binding.Subjects)); err != nil {
			return err
		}
	}
	for _, stored := range snapshot.ResourcePolicies {
		if err := add(1 + len(stored.Policy.Statements)); err != nil {
			return err
		}
		for _, statement := range stored.Policy.Statements {
			if err := add(len(statement.Resources) + len(statement.ClusterIDs)); err != nil {
				return err
			}
		}
	}
	return nil
}

type dependencyAccumulator struct {
	dependency Dependency
	subjects   map[string]struct{}
}

type compilationBuilder struct {
	compiler     *Compiler
	input        ResolvedOrganization
	tuples       map[authz.Tuple]struct{}
	provenance   map[RelationshipProvenance]struct{}
	dependencies map[string]dependencyAccumulator
	resources    map[string]ResourceAttestation
	publications map[publicationKey]*PublicationDecision
	structural   map[string]ResourceAttestation
	selections   map[string]string
	generations  map[string]string
	work         int
}

func (b *compilationBuilder) addWork(amount int) error {
	b.work += amount
	if b.work > b.compiler.limits.MaxWork {
		return fmt.Errorf("%w: expanded work exceeds %d", ErrCompilerLimit, b.compiler.limits.MaxWork)
	}
	return nil
}

func (b *compilationBuilder) addTuple(tuple authz.Tuple) error {
	if _, exists := b.tuples[tuple]; exists {
		return nil
	}
	if len(b.tuples) >= b.compiler.limits.MaxRelationships {
		return fmt.Errorf("%w: relationships exceed %d", ErrCompilerLimit, b.compiler.limits.MaxRelationships)
	}
	b.tuples[tuple] = struct{}{}
	return nil
}

func (b *compilationBuilder) compileIdentity() error {
	policies, err := indexActivePolicies(b.input.Snapshot)
	if err != nil {
		return err
	}
	roles, err := indexActiveRoles(b.input.Snapshot)
	if err != nil {
		return err
	}
	bindings, err := activeBindings(b.input.Snapshot)
	if err != nil {
		return err
	}
	registry := authz.CanonicalActionRegistry()
	for _, binding := range bindings {
		role, ok := roles[binding.Binding.RoleRef]
		if !ok {
			return fmt.Errorf("%w: RoleBinding %s references missing active Role %s", ErrInvalidCompilation, binding.Binding.Name, binding.Binding.RoleRef)
		}
		subjects := canonicalBindingSubjects(binding.Binding.Subjects, b.input.Subjects)
		refs := append([]string(nil), role.Role.PolicyRefs...)
		sort.Strings(refs)
		for _, ref := range refs {
			policy, ok := policies[ref]
			if !ok {
				return fmt.Errorf("%w: Role %s references missing active Policy %s", ErrInvalidCompilation, role.Role.Name, ref)
			}
			if err := b.recordDependency(binding, role, policy, subjects); err != nil {
				return err
			}
			statements := append([]Statement(nil), policy.Policy.Statements...)
			sort.Slice(statements, func(i, j int) bool { return statements[i].Sid < statements[j].Sid })
			for _, statement := range statements {
				if err := b.compileStatement(registry, binding, role, policy, statement, subjects); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func indexActivePolicies(snapshot OrganizationSnapshot) (map[string]StoredPolicy, error) {
	out := map[string]StoredPolicy{}
	for _, stored := range snapshot.Policies {
		if stored.DeletedAt != nil {
			continue
		}
		if stored.Policy.OrgID != snapshot.OrgID || stored.ActiveVersion <= 0 {
			return nil, fmt.Errorf("%w: Policy %s has invalid organization or version", ErrInvalidCompilation, stored.Policy.Name)
		}
		if err := ValidatePolicy(stored.Policy); err != nil {
			return nil, err
		}
		if _, duplicate := out[stored.Policy.Name]; duplicate {
			return nil, fmt.Errorf("%w: duplicate active Policy %s", ErrInvalidCompilation, stored.Policy.Name)
		}
		out[stored.Policy.Name] = stored
	}
	return out, nil
}

func indexActiveRoles(snapshot OrganizationSnapshot) (map[string]StoredRole, error) {
	out := map[string]StoredRole{}
	for _, stored := range snapshot.Roles {
		if stored.DeletedAt != nil {
			continue
		}
		if stored.Role.OrgID != snapshot.OrgID || stored.ActiveVersion <= 0 {
			return nil, fmt.Errorf("%w: Role %s has invalid organization or version", ErrInvalidCompilation, stored.Role.Name)
		}
		if err := ValidateRole(stored.Role); err != nil {
			return nil, err
		}
		if _, duplicate := out[stored.Role.Name]; duplicate {
			return nil, fmt.Errorf("%w: duplicate active Role %s", ErrInvalidCompilation, stored.Role.Name)
		}
		out[stored.Role.Name] = stored
	}
	return out, nil
}

func activeBindings(snapshot OrganizationSnapshot) ([]StoredRoleBinding, error) {
	var out []StoredRoleBinding
	seen := map[string]struct{}{}
	for _, stored := range snapshot.RoleBindings {
		if stored.DeletedAt != nil || !stored.Active {
			continue
		}
		if stored.Binding.OrgID != snapshot.OrgID || stored.ActiveVersion <= 0 {
			return nil, fmt.Errorf("%w: RoleBinding %s has invalid organization or version", ErrInvalidCompilation, stored.Binding.Name)
		}
		if err := ValidateRoleBinding(stored.Binding); err != nil {
			return nil, fmt.Errorf("%w: RoleBinding %s failed validation: %v", ErrInvalidCompilation, stored.Binding.Name, err)
		}
		if _, duplicate := seen[stored.Binding.Name]; duplicate {
			return nil, fmt.Errorf("%w: duplicate active RoleBinding %s", ErrInvalidCompilation, stored.Binding.Name)
		}
		seen[stored.Binding.Name] = struct{}{}
		out = append(out, stored)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Binding.Name < out[j].Binding.Name })
	return out, nil
}

func validateSubjectSnapshot(active SubjectSnapshot) error {
	teamNames := make(map[string]string, len(active.Teams))
	for name, id := range active.Teams {
		if !validDocumentName(name) || !validCanonicalID(id, false) {
			return fmt.Errorf("%w: malformed active team attestation", ErrInvalidCompilation)
		}
		if previous, duplicate := teamNames[id]; duplicate {
			return fmt.Errorf("%w: active teams %s and %s share stable ID %s", ErrInvalidCompilation, previous, name, id)
		}
		teamNames[id] = name
	}
	for id := range active.Users {
		if !validCanonicalID(id, false) {
			return fmt.Errorf("%w: malformed active user ID", ErrInvalidCompilation)
		}
	}
	return nil
}

func canonicalBindingSubjects(subjects []Subject, active SubjectSnapshot) []string {
	var out []string
	for _, subject := range subjects {
		switch subject.Kind {
		case SubjectTeam:
			if id, ok := active.Teams[subject.Name]; ok {
				out = append(out, authz.TeamMemberUserset(id))
			}
		case SubjectUser:
			if _, ok := active.Users[subject.Name]; ok {
				out = append(out, authz.UserObject(subject.Name))
			}
		}
	}
	sort.Strings(out)
	return out
}

func (b *compilationBuilder) recordDependency(binding StoredRoleBinding, role StoredRole, policy StoredPolicy, subjects []string) error {
	key := strings.Join([]string{policy.Policy.Name, role.Role.Name, binding.Binding.Name}, "\x00")
	accumulator, exists := b.dependencies[key]
	if !exists {
		if len(b.dependencies) >= b.compiler.limits.MaxDependencies {
			return fmt.Errorf("%w: dependencies exceed %d", ErrCompilerLimit, b.compiler.limits.MaxDependencies)
		}
		accumulator = dependencyAccumulator{dependency: Dependency{
			Policy: policy.Policy.Name, PolicyVersion: policy.ActiveVersion,
			Role: role.Role.Name, RoleVersion: role.ActiveVersion,
			RoleBinding: binding.Binding.Name, RoleBindingVersion: binding.ActiveVersion,
		}, subjects: map[string]struct{}{}}
	}
	for _, subject := range subjects {
		accumulator.subjects[subject] = struct{}{}
	}
	b.dependencies[key] = accumulator
	return b.addWork(1 + len(subjects))
}

func (b *compilationBuilder) compileStatement(registry authz.Registry, binding StoredRoleBinding, role StoredRole, policy StoredPolicy, statement Statement, subjects []string) error {
	key := identityResolutionKey(policy.Policy.Name, statement.Sid)
	resolved, ok := b.input.IdentityResolutions[key]
	if !ok {
		return fmt.Errorf("%w: missing resolution for %s", ErrInvalidCompilation, key)
	}
	selection, err := classifyStatementResolution(policy.Policy.OrgID, statement.Resources, statement.ResourceSelector)
	if err != nil {
		return err
	}
	if selection.Mode == selectionWholeType && len(resolved.Attestations) != 0 {
		return fmt.Errorf("%w: whole-type identity statement %s has concrete inventory", ErrInvalidCompilation, key)
	}
	canonical, err := resolutionForSelection(policy.Policy.OrgID, selection, resolved.Attestations)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(canonical, resolved.Resolution) {
		return fmt.Errorf("%w: resolution attestation mismatch for %s", ErrInvalidCompilation, key)
	}
	if err := validateResolution(policy.Policy.OrgID, statement.Resources, statement.ResourceSelector, resolved.Resolution); err != nil {
		return err
	}
	if err := b.recordResolution(key, selection, resolved); err != nil {
		return err
	}
	targets, err := statementTargets(policy.Policy.OrgID, selection, resolved.Attestations)
	if err != nil {
		return err
	}
	actions := map[string]struct{}{}
	for _, pattern := range statement.Actions {
		expanded, err := registry.ExpandActions(pattern, selection.ResourceType, authz.ActionClassIdentity)
		if err != nil {
			return err
		}
		for _, action := range expanded {
			actions[action] = struct{}{}
		}
	}
	actionIDs := make([]string, 0, len(actions))
	for action := range actions {
		actionIDs = append(actionIDs, action)
	}
	sort.Strings(actionIDs)
	prefix := "allow_"
	if statement.Effect == EffectDeny {
		prefix = "deny_"
	}
	for _, subject := range subjects {
		for _, action := range actionIDs {
			relation, err := registry.IdentityRelation(action, selection.ResourceType)
			if err != nil {
				return err
			}
			for _, target := range targets {
				object, err := target.OpenFGAObject()
				if err != nil {
					return err
				}
				tuple := authz.Tuple{User: subject, Relation: prefix + relation, Object: object}
				if err := b.addTuple(tuple); err != nil {
					return err
				}
				provenance := RelationshipProvenance{Relationship: tuple, Subject: subject, Chain: StatementProvenance{
					RoleBinding: binding.Binding.Name, RoleBindingVersion: binding.ActiveVersion,
					Role: role.Role.Name, RoleVersion: role.ActiveVersion,
					Policy: policy.Policy.Name, PolicyVersion: policy.ActiveVersion,
					Sid: statement.Sid, Effect: statement.Effect, Action: action,
					ResourceIRN: resourceIRNForTarget(target), SelectionHash: resolved.Resolution.SelectionHash,
				}}
				b.provenance[provenance] = struct{}{}
				if err := b.addWork(1); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func classifyStatementResolution(orgID string, resources []string, selector *ResourceSelector) (statementSelection, error) {
	return classifyStatementSelection(orgID, resources, selector)
}

func statementTargets(orgID string, selection statementSelection, attestations []ResourceAttestation) ([]authz.ResourceRef, error) {
	var targets []authz.ResourceRef
	for _, irn := range selection.Resources {
		if irn.WholeType {
			targets = append(targets, authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "organization", ID: irn.Organization})
		}
	}
	for _, attestation := range attestations {
		irn, err := ParseIRN(attestation.Resource.IRN)
		if err != nil {
			return nil, err
		}
		target, err := irn.ResourceRef(orgID)
		if err != nil {
			return nil, err
		}
		targets = append(targets, target)
	}
	byObject := map[string]authz.ResourceRef{}
	for _, target := range targets {
		object, err := target.OpenFGAObject()
		if err != nil {
			return nil, err
		}
		byObject[object] = target
	}
	objects := make([]string, 0, len(byObject))
	for object := range byObject {
		objects = append(objects, object)
	}
	sort.Strings(objects)
	out := make([]authz.ResourceRef, 0, len(objects))
	for _, object := range objects {
		out = append(out, byObject[object])
	}
	return out, nil
}

func resourceIRNForTarget(target authz.ResourceRef) string {
	irn, err := NewIRN(string(target.OrgID), target.Kind, target.ID)
	if err != nil {
		return ""
	}
	return irn.String()
}

func (b *compilationBuilder) recordResolution(key string, selection statementSelection, resolved StatementResolution) error {
	b.selections[key] = resolved.Resolution.SelectionHash
	for source, generation := range resolved.Resolution.SourceGenerations {
		b.generations[key+"/"+source] = generation
	}
	for _, attestation := range resolved.Attestations {
		if err := b.recordAttestation(attestation); err != nil {
			return err
		}
	}
	return b.addWork(1 + len(resolved.Attestations))
}

func (b *compilationBuilder) recordAttestation(attestation ResourceAttestation) error {
	irn := attestation.Resource.IRN
	if previous, exists := b.resources[irn]; exists && !reflect.DeepEqual(previous, attestation) {
		return fmt.Errorf("%w: conflicting attestations for %s", ErrInvalidCompilation, irn)
	}
	b.resources[irn] = attestation
	if attestation.Parent == nil {
		return nil
	}
	child, err := ParseIRN(irn)
	if err != nil {
		return err
	}
	childRef, err := child.ResourceRef(b.input.Snapshot.OrgID)
	if err != nil {
		return err
	}
	childObject, err := childRef.OpenFGAObject()
	if err != nil {
		return err
	}
	if attestation.Parent.OrgID != authz.OrgID(b.input.Snapshot.OrgID) {
		return fmt.Errorf("%w: structural parent crosses organizations", ErrInvalidCompilation)
	}
	parentObject, err := attestation.Parent.OpenFGAObject()
	if err != nil {
		return err
	}
	return b.addTuple(authz.Tuple{User: parentObject, Relation: authz.RelationParent, Object: childObject})
}

func (b *compilationBuilder) compileStructuralParents() error {
	orgID := b.input.Snapshot.OrgID
	organization, err := organizationToken(orgID)
	if err != nil {
		return err
	}
	registry := authz.CanonicalActionRegistry()
	for _, original := range b.input.StructuralParents {
		attestation := original
		if attestation.Parent == nil {
			return fmt.Errorf("%w: structural resource %s has no parent", ErrInvalidCompilation, attestation.Resource.IRN)
		}
		parent := *attestation.Parent
		attestation.Parent = &parent
		irn, err := ParseIRN(attestation.Resource.IRN)
		if err != nil || irn.WholeType {
			return fmt.Errorf("%w: invalid structural resource IRN", ErrInvalidCompilation)
		}
		selection := statementSelection{Mode: selectionExact, ResourceType: irn.ResourceType, Resources: []IRN{irn}}
		if _, err := resolutionForSelection(orgID, selection, []ResourceAttestation{attestation}); err != nil {
			return fmt.Errorf("%w: invalid structural attestation: %v", ErrInvalidCompilation, err)
		}
		resource, err := irn.ResourceRef(orgID)
		if err != nil {
			return err
		}
		if parent.OrgID != authz.OrgID(orgID) {
			return fmt.Errorf("%w: structural parent crosses organizations", ErrInvalidCompilation)
		}
		if _, err := parent.OpenFGAObject(); err != nil {
			return fmt.Errorf("%w: invalid structural parent: %v", ErrInvalidCompilation, err)
		}
		spec, ok := registry.LookupResource(resource.Kind)
		if !ok {
			return fmt.Errorf("%w: unknown structural resource %s", ErrInvalidCompilation, resource.Kind)
		}
		allowed := false
		for _, parentSpec := range spec.Parents {
			if parentSpec.Kind == parent.Kind && parentSpec.Purpose == authz.ParentEdgeStructural {
				allowed = true
				break
			}
		}
		if !allowed || (parent.Kind == "organization" && parent.ID != organization) || (parent.Kind == "cluster" && attestation.ClusterID != parent.ID) {
			return fmt.Errorf("%w: invalid %s to %s structural parent", ErrInvalidCompilation, resource.Kind, parent.Kind)
		}
		key := irn.String()
		if previous, exists := b.structural[key]; exists {
			if !reflect.DeepEqual(previous, attestation) {
				return fmt.Errorf("%w: conflicting structural attestations for %s", ErrInvalidCompilation, key)
			}
			continue
		}
		if err := b.recordAttestation(attestation); err != nil {
			return err
		}
		b.structural[key] = attestation
		if err := b.addWork(1); err != nil {
			return err
		}
	}
	return nil
}

func (b *compilationBuilder) finish() (Compilation, error) {
	tuples := make([]authz.Tuple, 0, len(b.tuples))
	for tuple := range b.tuples {
		tuples = append(tuples, tuple)
	}
	provenance := make([]RelationshipProvenance, 0, len(b.provenance))
	for item := range b.provenance {
		provenance = append(provenance, item)
	}
	sort.Slice(provenance, func(i, j int) bool { return provenanceSortKey(provenance[i]) < provenanceSortKey(provenance[j]) })
	dependencies := make([]Dependency, 0, len(b.dependencies))
	for _, accumulator := range b.dependencies {
		dependency := accumulator.dependency
		for subject := range accumulator.subjects {
			dependency.Subjects = append(dependency.Subjects, subject)
		}
		sort.Strings(dependency.Subjects)
		dependencies = append(dependencies, dependency)
	}
	sort.Slice(dependencies, func(i, j int) bool {
		if dependencies[i].Policy != dependencies[j].Policy {
			return dependencies[i].Policy < dependencies[j].Policy
		}
		if dependencies[i].Role != dependencies[j].Role {
			return dependencies[i].Role < dependencies[j].Role
		}
		return dependencies[i].RoleBinding < dependencies[j].RoleBinding
	})
	documentHash, err := canonicalSnapshotHash(b.input.Snapshot)
	if err != nil {
		return Compilation{}, err
	}
	resources := make([]ResourceAttestation, 0, len(b.resources))
	for _, resource := range b.resources {
		resources = append(resources, resource)
	}
	sort.Slice(resources, func(i, j int) bool { return resources[i].Resource.IRN < resources[j].Resource.IRN })
	resourceHash, err := canonicalHash(struct {
		Version   string                `json:"version"`
		Resources []ResourceAttestation `json:"resources"`
	}{"iam-resources-v1", resources})
	if err != nil {
		return Compilation{}, err
	}
	selectionParts := make([]string, 0, len(b.selections))
	for key, hash := range b.selections {
		selectionParts = append(selectionParts, key+":"+hash)
	}
	sort.Strings(selectionParts)
	selectorHash, err := canonicalHash(struct {
		Version    string   `json:"version"`
		Selections []string `json:"selections"`
	}{"iam-selector-set-v1", selectionParts})
	if err != nil {
		return Compilation{}, err
	}
	publications := make([]PublicationDecision, 0, len(b.publications))
	publicationEdges := make([]string, 0, len(b.publications))
	for _, decision := range b.publications {
		publications = append(publications, *decision)
		if decision.Edge != nil {
			publicationEdges = append(publicationEdges, decision.Edge.User+"\x00"+decision.Edge.Relation+"\x00"+decision.Edge.Object)
		}
	}
	sort.Slice(publications, func(i, j int) bool {
		if publications[i].Resource.ID != publications[j].Resource.ID {
			return publications[i].Resource.ID < publications[j].Resource.ID
		}
		return publications[i].Parent.ID < publications[j].Parent.ID
	})
	sort.Strings(publicationEdges)
	publicationHash, err := canonicalHash(struct {
		Version string   `json:"version"`
		Edges   []string `json:"edges"`
	}{"iam-publication-v1", publicationEdges})
	if err != nil {
		return Compilation{}, err
	}
	structural := make([]ResourceAttestation, 0, len(b.structural))
	for _, attestation := range b.structural {
		structural = append(structural, attestation)
	}
	sort.Slice(structural, func(i, j int) bool { return structural[i].Resource.IRN < structural[j].Resource.IRN })
	return Compilation{
		OrgID: b.input.Snapshot.OrgID, Revision: b.input.Snapshot.Revision,
		Relationships: authz.CanonicalTuples(tuples), Provenance: provenance, Dependencies: dependencies, Publications: publications,
		StructuralParents: structural,
		DocumentHash:      documentHash, ResourceHash: resourceHash, SelectorHash: selectorHash, PublicationHash: publicationHash,
		SourceGenerations: b.generations,
	}, nil
}

func provenanceSortKey(item RelationshipProvenance) string {
	return strings.Join([]string{
		item.Relationship.User, item.Relationship.Relation, item.Relationship.Object, item.Subject,
		item.Chain.RoleBinding, item.Chain.Role, item.Chain.Policy, item.Chain.Sid, item.Chain.Action, item.Chain.ResourceIRN,
	}, "\x00")
}

type snapshotHashRecord struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Version   int64  `json:"version"`
	Hash      string `json:"hash"`
	Document  any    `json:"document"`
	Active    bool   `json:"active,omitempty"`
	Ownership string `json:"ownership,omitempty"`
}

func canonicalSnapshotHash(snapshot OrganizationSnapshot) (string, error) {
	var records []snapshotHashRecord
	for _, stored := range snapshot.Policies {
		if stored.DeletedAt == nil {
			document := stored.Policy
			document.Statements = append([]Statement(nil), stored.Policy.Statements...)
			for index := range document.Statements {
				document.Statements[index].Actions = append([]string(nil), document.Statements[index].Actions...)
				document.Statements[index].Resources = append([]string(nil), document.Statements[index].Resources...)
			}
			canonicalPolicy(&document)
			records = append(records, snapshotHashRecord{Kind: "Policy", Name: stored.Policy.Name, Version: stored.ActiveVersion, Hash: stored.ContentHash, Document: document})
		}
	}
	for _, stored := range snapshot.Roles {
		if stored.DeletedAt == nil {
			document := stored.Role
			document.PolicyRefs = append([]string(nil), stored.Role.PolicyRefs...)
			sort.Strings(document.PolicyRefs)
			records = append(records, snapshotHashRecord{Kind: "Role", Name: stored.Role.Name, Version: stored.ActiveVersion, Hash: stored.ContentHash, Document: document})
		}
	}
	for _, stored := range snapshot.RoleBindings {
		if stored.DeletedAt == nil && stored.Active {
			document := stored.Binding
			document.Subjects = append([]Subject(nil), stored.Binding.Subjects...)
			sort.Slice(document.Subjects, func(i, j int) bool {
				if document.Subjects[i].Kind != document.Subjects[j].Kind {
					return document.Subjects[i].Kind < document.Subjects[j].Kind
				}
				return document.Subjects[i].Name < document.Subjects[j].Name
			})
			records = append(records, snapshotHashRecord{Kind: "RoleBinding", Name: stored.Binding.Name, Version: stored.ActiveVersion, Hash: stored.ContentHash, Document: document, Active: true})
		}
	}
	for _, stored := range snapshot.ResourcePolicies {
		if stored.DeletedAt == nil {
			document := stored.Policy
			document.Statements = append([]ResourcePolicyStatement(nil), stored.Policy.Statements...)
			for index := range document.Statements {
				document.Statements[index].Resources = append([]string(nil), document.Statements[index].Resources...)
				document.Statements[index].ClusterIDs = append([]string(nil), document.Statements[index].ClusterIDs...)
			}
			canonicalResourcePolicy(&document)
			records = append(records, snapshotHashRecord{Kind: "ResourcePolicy", Name: stored.Policy.Name, Version: stored.ActiveVersion, Hash: stored.ContentHash, Document: document, Ownership: string(stored.Ownership)})
		}
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].Kind != records[j].Kind {
			return records[i].Kind < records[j].Kind
		}
		return records[i].Name < records[j].Name
	})
	return canonicalHash(struct {
		Version   string               `json:"version"`
		OrgID     string               `json:"orgId"`
		Documents []snapshotHashRecord `json:"documents"`
	}{"iam-documents-v1", snapshot.OrgID, records})
}

// Diff computes retractions and grants relative to a previous desired compilation.
func (c Compilation) Diff(previous Compilation) (ProjectionChanges, error) {
	if c.OrgID != previous.OrgID {
		return ProjectionChanges{}, fmt.Errorf("%w: cannot diff organizations %s and %s", ErrInvalidCompilation, previous.OrgID, c.OrgID)
	}
	current := make(map[authz.Tuple]struct{}, len(c.Relationships))
	for _, tuple := range c.Relationships {
		current[tuple] = struct{}{}
	}
	old := make(map[authz.Tuple]struct{}, len(previous.Relationships))
	for _, tuple := range previous.Relationships {
		old[tuple] = struct{}{}
	}
	changes := ProjectionChanges{}
	for tuple := range old {
		if _, ok := current[tuple]; !ok {
			changes.Retract = append(changes.Retract, tuple)
		}
	}
	for tuple := range current {
		if _, ok := old[tuple]; !ok {
			changes.Grant = append(changes.Grant, tuple)
		}
	}
	changes.Retract = authz.CanonicalTuples(changes.Retract)
	changes.Grant = authz.CanonicalTuples(changes.Grant)
	return changes, nil
}

func identityResolutionKey(policyName, sid string) string {
	return "Policy\x00" + policyName + "\x00" + sid
}

func publicationResolutionKey(policyName, sid string) string {
	return "ResourcePolicy\x00" + policyName + "\x00" + sid
}

// AccessQuery identifies one typed explanation request over compiled desired state.
type AccessQuery struct {
	Subject   authz.Subject
	TeamIDs   []string
	Action    authz.Action
	Resource  authz.ResourceRef
	ClusterID string
}

// ExplanationReason classifies a desired-state access outcome.
type ExplanationReason string

const (
	ExplanationAllow        ExplanationReason = "allow"
	ExplanationDefaultDeny  ExplanationReason = "default_deny"
	ExplanationExplicitDeny ExplanationReason = "explicit_deny"
	ExplanationUnpublished  ExplanationReason = "unpublished"
)

// Explanation retains the complete identity and publication decision evidence.
type Explanation struct {
	Allowed         bool                     `json:"allowed"`
	Reason          ExplanationReason        `json:"reason"`
	IdentityAllows  []RelationshipProvenance `json:"identityAllows,omitempty"`
	IdentityDenies  []RelationshipProvenance `json:"identityDenies,omitempty"`
	Publications    []PublicationDecision    `json:"publications,omitempty"`
	DocumentHash    string                   `json:"documentHash"`
	SelectorHash    string                   `json:"selectorHash"`
	PublicationHash string                   `json:"publicationHash"`
}

// Explain reports desired-state access with composition and publication provenance.
func (c Compilation) Explain(query AccessQuery) (Explanation, error) {
	explanation := Explanation{DocumentHash: c.DocumentHash, SelectorHash: c.SelectorHash, PublicationHash: c.PublicationHash}
	if query.Subject.OrgID != authz.OrgID(c.OrgID) || query.Resource.OrgID != authz.OrgID(c.OrgID) {
		return explanation, fmt.Errorf("%w: explanation subject and resource must match compilation organization", ErrInvalidCompilation)
	}
	user, err := query.Subject.OpenFGAUser()
	if err != nil {
		return explanation, err
	}
	object, err := query.Resource.OpenFGAObject()
	if err != nil {
		return explanation, err
	}
	relation, err := authz.CanonicalActionRegistry().IdentityRelation(string(query.Action), query.Resource.Kind)
	if err != nil {
		return explanation, err
	}
	principals := map[string]struct{}{user: {}}
	for _, teamID := range query.TeamIDs {
		if !validCanonicalID(teamID, false) {
			return explanation, fmt.Errorf("%w: malformed explanation team ID", ErrInvalidCompilation)
		}
		principals[authz.TeamMemberUserset(teamID)] = struct{}{}
	}
	organizationObject := authz.OrgObject(c.OrgID)
	inherited := object == organizationObject || c.hasParentPath(object, organizationObject)
	for _, provenance := range c.Provenance {
		if provenance.Chain.Action != string(query.Action) {
			continue
		}
		if _, ok := principals[provenance.Relationship.User]; !ok {
			continue
		}
		if provenance.Relationship.Object != object && (!inherited || provenance.Relationship.Object != organizationObject) {
			continue
		}
		switch provenance.Relationship.Relation {
		case "allow_" + relation:
			explanation.IdentityAllows = append(explanation.IdentityAllows, provenance)
		case "deny_" + relation:
			explanation.IdentityDenies = append(explanation.IdentityDenies, provenance)
		}
	}
	publishable := query.Resource.Kind == "catalog_item" || query.Resource.Kind == "template"
	published := !publishable
	if publishable {
		if query.ClusterID != "" && !validCanonicalID(query.ClusterID, false) {
			return explanation, fmt.Errorf("%w: malformed explanation cluster ID", ErrInvalidCompilation)
		}
		for _, decision := range c.Publications {
			decisionObject, err := decision.Resource.OpenFGAObject()
			if err != nil || decisionObject != object {
				continue
			}
			matchingPath := decision.Parent.Kind == "organization"
			if query.ClusterID != "" && decision.Parent.Kind == "cluster" && decision.Parent.ID == query.ClusterID {
				matchingPath = true
			}
			if query.ClusterID == "" && decision.Parent.Kind != "organization" {
				matchingPath = false
			}
			if !matchingPath {
				continue
			}
			explanation.Publications = append(explanation.Publications, decision)
			published = published || decision.Published
		}
	}
	switch {
	case len(explanation.IdentityDenies) > 0:
		explanation.Reason = ExplanationExplicitDeny
	case len(explanation.IdentityAllows) == 0:
		explanation.Reason = ExplanationDefaultDeny
	case !published:
		explanation.Reason = ExplanationUnpublished
	default:
		explanation.Allowed = true
		explanation.Reason = ExplanationAllow
	}
	return explanation, nil
}

func (c Compilation) hasParentPath(object, organization string) bool {
	parents := map[string][]string{}
	for _, tuple := range c.Relationships {
		if tuple.Relation == authz.RelationParent {
			parents[tuple.Object] = append(parents[tuple.Object], tuple.User)
		}
	}
	queue := []string{object}
	seen := map[string]struct{}{object: {}}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, parent := range parents[current] {
			if parent == organization {
				return true
			}
			if _, ok := seen[parent]; ok {
				continue
			}
			seen[parent] = struct{}{}
			queue = append(queue, parent)
		}
	}
	return false
}

// DependenciesForPolicy returns active downstream impact for one Policy.
func (c Compilation) DependenciesForPolicy(name string) []Dependency {
	var out []Dependency
	for _, dependency := range c.Dependencies {
		if dependency.Policy == name {
			copy := dependency
			copy.Subjects = append([]string(nil), dependency.Subjects...)
			out = append(out, copy)
		}
	}
	return out
}
