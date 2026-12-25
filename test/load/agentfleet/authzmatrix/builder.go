package authzmatrix

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/openfga/go-sdk/client"

	"github.com/7K-Inari/inari-server/internal/authz"
)

type matrixBuilder struct {
	input     MatrixInput
	evaluator *Evaluator
	rows      []Row
	seen      map[string]string
	counts    map[string]int
	targets   []string
}

// Build generates the complete declared matrix without executing or mutating
// any external state. Every current/tombstone class requires negative evidence
// and either current allows or an authenticated linked positive control.
func Build(input MatrixInput) (*Matrix, error) {
	if err := ValidateSuperuserDependency(input.Model); err != nil {
		return nil, err
	}
	personas := canonicalUsers(input.Personas)
	if len(personas) == 0 {
		return nil, errors.New("authzmatrix: persona universe is empty")
	}
	actual := canonicalUsers(input.ActualSuperusers)
	approved := canonicalUsers(input.ApprovedBreakGlass)
	approvedSet := map[string]bool{}
	for _, identity := range approved {
		approvedSet[identity] = true
	}
	for _, identity := range actual {
		if !approvedSet[identity] {
			return nil, errors.New("authzmatrix: undeclared actual superuser membership")
		}
	}
	approvedRaw := make([]string, 0, len(approved))
	for _, identity := range approved {
		approvedRaw = append(approvedRaw, strings.TrimPrefix(identity, "user:"))
	}
	evaluator, err := NewEvaluator(input.Model, input.Desired, approvedRaw)
	if err != nil {
		return nil, err
	}
	builder := &matrixBuilder{input: input, evaluator: evaluator, seen: map[string]string{}, counts: map[string]int{}}
	for _, parent := range input.ParentObjects {
		if objectType(parent.Object) == authz.TypeResourceTarget {
			builder.targets = append(builder.targets, parent.Object)
		}
	}
	sort.Strings(builder.targets)
	organizationRelations, err := modelRelations(input.Model, authz.TypeOrganization)
	if err != nil {
		return nil, err
	}
	for _, organization := range input.Organizations {
		if objectType(organization.Object) != authz.TypeOrganization {
			return nil, fmt.Errorf("authzmatrix: invalid organization object %q", organization.Object)
		}
		for _, persona := range personas {
			for _, relation := range organizationRelations {
				if err := builder.addCheck(organization.Class, persona, relation, organization.Object); err != nil {
					return nil, err
				}
			}
		}
	}
	teamRelations, err := modelRelations(input.Model, authz.TypeTeam)
	if err != nil {
		return nil, err
	}
	for _, team := range input.Teams {
		if objectType(team.Object) != authz.TypeTeam {
			return nil, fmt.Errorf("authzmatrix: invalid team object %q", team.Object)
		}
		for _, persona := range personas {
			for _, relation := range teamRelations {
				if err := builder.addCheck(team.Class, persona, relation, team.Object); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, parent := range input.ParentObjects {
		typeName := objectType(parent.Object)
		relations, err := modelRelations(input.Model, typeName)
		if err != nil {
			return nil, err
		}
		subjects := append([]string(nil), personas...)
		subjects = append(subjects, parent.StructuralSubjects...)
		for _, tuple := range input.Desired {
			if tuple.Object == parent.Object && tuple.Relation == authz.RelationParent {
				subjects = append(subjects, tuple.User)
			}
		}
		subjects = uniqueSorted(subjects)
		for _, subject := range subjects {
			for _, relation := range relations {
				if err := builder.addCheck(parent.Class, subject, relation, parent.Object); err != nil {
					return nil, err
				}
			}
		}
	}
	platformSubjects := uniqueSorted(append(append([]string(nil), personas...), actual...))
	for _, subject := range platformSubjects {
		if err := builder.addCheck("platform", subject, authz.RelationOrgCreator, authz.ObjectPlatform); err != nil {
			return nil, err
		}
	}
	for _, persona := range personas {
		for _, relation := range []string{authz.RelationViewer, authz.RelationUse, authz.RelationProvision, authz.RelationManage} {
			if err := builder.addList("list.resource_target", persona, relation, authz.TypeResourceTarget); err != nil {
				return nil, err
			}
		}
	}
	sort.Slice(builder.rows, func(i, j int) bool { return builder.rows[i].Key < builder.rows[j].Key })
	if err := builder.validateCoverage(); err != nil {
		return nil, err
	}
	paths, err := SuperuserDependencyPaths(input.Model)
	if err != nil {
		return nil, err
	}
	return &Matrix{
		Rows: builder.rows, ExpectedCounts: builder.counts, SuperuserDependencyPaths: paths,
		ActualSuperuserCount: len(actual), ApprovedBreakGlassCount: len(approved),
	}, nil
}

func (b *matrixBuilder) addCheck(class, user, relation, object string) error {
	expected, err := b.evaluator.Check(user, relation, object)
	if err != nil {
		return err
	}
	return b.addRow(Row{Operation: "check", Class: class, User: user, Relation: relation, Object: object, Expected: expected})
}

func (b *matrixBuilder) addList(class, user, relation, objectType string) error {
	expected := []string{}
	for _, object := range b.targets {
		allowed, err := b.evaluator.Check(user, relation, object)
		if err != nil {
			return err
		}
		if allowed {
			expected = append(expected, object)
		}
	}
	return b.addRow(Row{Operation: "list_objects", Class: class, User: user, Relation: relation, ObjectType: objectType, ExpectedObjects: expected})
}

func (b *matrixBuilder) addRow(row Row) error {
	identityBytes, err := json.Marshal([]string{row.Operation, row.User, row.Relation, row.Object, row.ObjectType})
	if err != nil {
		return err
	}
	identity := string(identityBytes)
	digest := sha256.Sum256(identityBytes)
	row.Key = hex.EncodeToString(digest[:])
	if previous, found := b.seen[row.Key]; found {
		return fmt.Errorf("authzmatrix: duplicate/colliding row identity: previous=%s current=%s", previous, identity)
	}
	b.seen[row.Key] = identity
	b.rows = append(b.rows, row)
	b.counts[row.Class]++
	return nil
}

func (b *matrixBuilder) validateCoverage() error {
	allows := map[string]int{}
	denies := map[string]int{}
	for _, row := range b.rows {
		key := coverageKey(row.Class, row.Operation, row.Relation)
		positive := row.Expected
		if row.Operation == "list_objects" {
			positive = len(row.ExpectedObjects) > 0
		}
		if positive {
			allows[key]++
		} else {
			denies[key]++
		}
	}
	for _, class := range b.input.RequiredClasses {
		if b.counts[class] == 0 {
			return fmt.Errorf("authzmatrix: required class %q has no rows", class)
		}
	}
	keys := map[string]bool{}
	for key := range allows {
		keys[key] = true
	}
	for key := range denies {
		keys[key] = true
	}
	for key := range keys {
		denyCount := denies[key]
		if denyCount == 0 {
			return fmt.Errorf("authzmatrix: %s has no negative coverage", key)
		}
		if allows[key] > 0 {
			continue
		}
		if b.input.TrustedPositiveControls[key] > 0 {
			continue
		}
		parts := strings.SplitN(key, "|", 3)
		linkedClass := b.input.PositiveControlLinks[parts[0]]
		if linkedClass != "" {
			linkedKey := coverageKey(linkedClass, parts[1], parts[2])
			if allows[linkedKey] > 0 {
				continue
			}
		}
		return fmt.Errorf("authzmatrix: %s lacks a current or authenticated positive control", key)
	}
	return nil
}

func coverageKey(class, operation, relation string) string {
	return class + "|" + operation + "|" + relation
}

func canonicalUsers(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" {
			out = append(out, authz.UserObject(strings.TrimPrefix(value, "user:")))
		}
	}
	return uniqueSorted(out)
}

func uniqueSorted(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

func objectType(object string) string {
	typeName, _, _ := strings.Cut(object, ":")
	return typeName
}

func modelRelations(model client.ClientWriteAuthorizationModelRequest, typeName string) ([]string, error) {
	for _, definition := range model.TypeDefinitions {
		if definition.Type != typeName {
			continue
		}
		if definition.Relations == nil {
			return nil, fmt.Errorf("authzmatrix: %s has no relations", typeName)
		}
		relations := make([]string, 0, len(*definition.Relations))
		for relation := range *definition.Relations {
			relations = append(relations, relation)
		}
		sort.Strings(relations)
		return relations, nil
	}
	return nil, fmt.Errorf("authzmatrix: unknown object type %q", typeName)
}
