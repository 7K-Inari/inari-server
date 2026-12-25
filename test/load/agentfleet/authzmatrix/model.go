// Package authzmatrix provides TEST-ONLY canonical authorization evaluation and
// evidence generation. It never writes to OpenFGA, PostgreSQL or Keycloak.
package authzmatrix

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	openfga "github.com/openfga/go-sdk"
	"github.com/openfga/go-sdk/client"

	"github.com/7K-Inari/inari-server/internal/authz"
)

type tupleIndexKey struct {
	object   string
	relation string
}

type evaluationKey struct {
	user     string
	relation string
	object   string
}

type evaluationResult struct {
	allowed bool
	err     error
}

// Evaluator computes expected decisions from canonical model + desired tuples.
type Evaluator struct {
	definitions  map[string]map[string]openfga.Userset
	tuples       map[tupleIndexKey][]authz.Tuple
	relatedTypes map[string]map[string][]string
}

// NewEvaluator validates the supported canonical model subset. Approved
// break-glass identities are explicit expected evidence, not actual tuple reads.
func NewEvaluator(model client.ClientWriteAuthorizationModelRequest, desired []authz.Tuple, approvedBreakGlass []string) (*Evaluator, error) {
	if model.SchemaVersion != "1.1" {
		return nil, fmt.Errorf("authzmatrix: unsupported schema %q", model.SchemaVersion)
	}
	if model.Conditions != nil && len(*model.Conditions) > 0 {
		return nil, errors.New("authzmatrix: conditions are unsupported")
	}
	evaluator := &Evaluator{
		definitions: map[string]map[string]openfga.Userset{}, tuples: map[tupleIndexKey][]authz.Tuple{},
		relatedTypes: map[string]map[string][]string{},
	}
	for _, definition := range model.TypeDefinitions {
		if definition.Type == "" {
			return nil, errors.New("authzmatrix: type definition lacks identity")
		}
		relations := map[string]openfga.Userset{}
		if definition.Relations == nil {
			evaluator.definitions[definition.Type] = relations
			continue
		}
		for name, userset := range *definition.Relations {
			if name == "" {
				return nil, errors.New("authzmatrix: empty relation")
			}
			if err := validateUserset(userset); err != nil {
				return nil, fmt.Errorf("authzmatrix: %s#%s: %w", definition.Type, name, err)
			}
			relations[name] = userset
		}
		evaluator.definitions[definition.Type] = relations
		related := map[string][]string{}
		if definition.Metadata != nil && definition.Metadata.Relations != nil {
			for relationName, metadata := range *definition.Metadata.Relations {
				if metadata.DirectlyRelatedUserTypes == nil {
					continue
				}
				for _, reference := range *metadata.DirectlyRelatedUserTypes {
					if reference.Relation == nil {
						related[relationName] = append(related[relationName], reference.Type)
					}
				}
			}
		}
		evaluator.relatedTypes[definition.Type] = related
	}
	for _, tuple := range desired {
		evaluator.addTuple(tuple)
	}
	for _, identity := range approvedBreakGlass {
		if identity == "" {
			return nil, errors.New("authzmatrix: empty approved break-glass identity")
		}
		evaluator.addTuple(authz.Tuple{User: authz.UserObject(identity), Relation: authz.RelationSuperuser, Object: authz.ObjectPlatform})
	}
	return evaluator, nil
}

func (e *Evaluator) addTuple(tuple authz.Tuple) {
	key := tupleIndexKey{object: tuple.Object, relation: tuple.Relation}
	e.tuples[key] = append(e.tuples[key], tuple)
}

// Check evaluates one fully qualified user/relation/object decision.
func (e *Evaluator) Check(user, relation, object string) (bool, error) {
	if e == nil || user == "" || relation == "" || object == "" {
		return false, errors.New("authzmatrix: user, relation and object are required")
	}
	return e.evaluate(user, relation, object, map[evaluationKey]bool{}, map[evaluationKey]evaluationResult{})
}

func (e *Evaluator) evaluate(user, relation, object string, visiting map[evaluationKey]bool, memo map[evaluationKey]evaluationResult) (bool, error) {
	key := evaluationKey{user: user, relation: relation, object: object}
	if result, found := memo[key]; found {
		return result.allowed, result.err
	}
	if visiting[key] {
		return false, fmt.Errorf("authzmatrix: cycle evaluating %s#%s@%s", user, relation, object)
	}
	objectType, _, found := strings.Cut(object, ":")
	if !found {
		return false, fmt.Errorf("authzmatrix: malformed object %q", object)
	}
	relations, found := e.definitions[objectType]
	if !found {
		return false, fmt.Errorf("authzmatrix: unknown object type %q", objectType)
	}
	userset, found := relations[relation]
	if !found {
		return false, fmt.Errorf("authzmatrix: unknown relation %s#%s", objectType, relation)
	}
	visiting[key] = true
	allowed, err := e.evaluateUserset(userset, user, relation, object, visiting, memo)
	delete(visiting, key)
	result := evaluationResult{allowed: allowed, err: err}
	memo[key] = result
	return allowed, err
}

func (e *Evaluator) evaluateUserset(userset openfga.Userset, user, relation, object string, visiting map[evaluationKey]bool, memo map[evaluationKey]evaluationResult) (bool, error) {
	switch {
	case userset.This != nil:
		for _, tuple := range e.tuples[tupleIndexKey{object: object, relation: relation}] {
			if tuple.User == user {
				return true, nil
			}
			usersetObject, usersetRelation, usersetFound := strings.Cut(tuple.User, "#")
			if !usersetFound {
				continue
			}
			allowed, err := e.evaluate(user, usersetRelation, usersetObject, visiting, memo)
			if err != nil {
				return false, err
			}
			if allowed {
				return true, nil
			}
		}
		return false, nil
	case userset.ComputedUserset != nil:
		return e.evaluate(user, relationName(userset.ComputedUserset), object, visiting, memo)
	case userset.TupleToUserset != nil:
		tupleset := userset.TupleToUserset.Tupleset
		computed := userset.TupleToUserset.ComputedUserset
		for _, tuple := range e.tuples[tupleIndexKey{object: object, relation: relationName(&tupleset)}] {
			if strings.Contains(tuple.User, "#") {
				return false, errors.New("authzmatrix: tuple-to-userset parent cannot itself be a userset")
			}
			allowed, err := e.evaluate(user, relationName(&computed), tuple.User, visiting, memo)
			if err != nil {
				return false, err
			}
			if allowed {
				return true, nil
			}
		}
		return false, nil
	case userset.Union != nil:
		for _, child := range userset.Union.Child {
			allowed, err := e.evaluateUserset(child, user, relation, object, visiting, memo)
			if err != nil {
				return false, err
			}
			if allowed {
				return true, nil
			}
		}
		return false, nil
	default:
		return false, errors.New("authzmatrix: unsupported expression")
	}
}

func relationName(relation *openfga.ObjectRelation) string {
	if relation == nil || relation.Relation == nil {
		return ""
	}
	return *relation.Relation
}

func validateUserset(userset openfga.Userset) error {
	alternatives := 0
	if userset.This != nil {
		alternatives++
	}
	if userset.ComputedUserset != nil {
		alternatives++
		if relationName(userset.ComputedUserset) == "" {
			return errors.New("computed userset lacks relation")
		}
	}
	if userset.TupleToUserset != nil {
		alternatives++
		if relationName(&userset.TupleToUserset.Tupleset) == "" || relationName(&userset.TupleToUserset.ComputedUserset) == "" {
			return errors.New("tuple-to-userset lacks tupleset/computed relation")
		}
	}
	if userset.Union != nil {
		alternatives++
		if len(userset.Union.Child) == 0 {
			return errors.New("union has no children")
		}
		for _, child := range userset.Union.Child {
			if err := validateUserset(child); err != nil {
				return err
			}
		}
	}
	if userset.Intersection != nil || userset.Difference != nil {
		return errors.New("unsupported intersection/difference expression")
	}
	if alternatives != 1 {
		return errors.New("unsupported empty or multi-representation expression")
	}
	return nil
}

// SuperuserDependencyPaths reports all canonical relation paths reaching the
// unmanaged platform.superuser relation. Tuple-to-userset traversal is
// conservative: a possible additional dependency blocks rather than escaping.
func SuperuserDependencyPaths(model client.ClientWriteAuthorizationModelRequest) ([]string, error) {
	evaluator, err := NewEvaluator(model, nil, nil)
	if err != nil {
		return nil, err
	}
	paths := map[string]bool{}
	for typeName, relations := range evaluator.definitions {
		for relation := range relations {
			if typeName == authz.TypePlatform && relation == authz.RelationSuperuser {
				continue
			}
			if err := evaluator.walkSuperuser(typeName, relation, nil, map[string]bool{}, paths); err != nil {
				return nil, err
			}
		}
	}
	out := make([]string, 0, len(paths))
	for path := range paths {
		out = append(out, path)
	}
	sort.Strings(out)
	return out, nil
}

func (e *Evaluator) walkSuperuser(typeName, relation string, path []string, visiting map[string]bool, paths map[string]bool) error {
	key := typeName + ":" + relation
	if visiting[key] {
		return fmt.Errorf("authzmatrix: cycle in dependency path %s", key)
	}
	userset, found := e.definitions[typeName][relation]
	if !found {
		return nil
	}
	visiting[key] = true
	defer delete(visiting, key)
	path = append(append([]string(nil), path...), key)
	return e.walkUsersetSuperuser(typeName, userset, path, visiting, paths)
}

func (e *Evaluator) walkUsersetSuperuser(typeName string, userset openfga.Userset, path []string, visiting map[string]bool, paths map[string]bool) error {
	switch {
	case userset.This != nil:
		return nil
	case userset.ComputedUserset != nil:
		return e.walkComputedSuperuser(typeName, relationName(userset.ComputedUserset), path, visiting, paths)
	case userset.TupleToUserset != nil:
		computed := relationName(&userset.TupleToUserset.ComputedUserset)
		if computed == authz.RelationSuperuser {
			paths[strings.Join(append(path, authz.TypePlatform+":"+authz.RelationSuperuser), " -> ")] = true
			return nil
		}
		tupleset := relationName(&userset.TupleToUserset.Tupleset)
		parentTypes, declared := e.relatedTypes[typeName][tupleset]
		if !declared || len(parentTypes) == 0 {
			return fmt.Errorf("authzmatrix: %s#%s has no declared tuple-to-userset parent types", typeName, tupleset)
		}
		for _, candidateType := range parentTypes {
			if _, found := e.definitions[candidateType][computed]; found {
				if err := e.walkSuperuser(candidateType, computed, path, visiting, paths); err != nil {
					return err
				}
			}
		}
		return nil
	case userset.Union != nil:
		for _, child := range userset.Union.Child {
			if err := e.walkUsersetSuperuser(typeName, child, path, visiting, paths); err != nil {
				return err
			}
		}
		return nil
	default:
		return errors.New("authzmatrix: unsupported dependency expression")
	}
}

func (e *Evaluator) walkComputedSuperuser(typeName, relation string, path []string, visiting map[string]bool, paths map[string]bool) error {
	if typeName == authz.TypePlatform && relation == authz.RelationSuperuser {
		paths[strings.Join(append(path, typeName+":"+relation), " -> ")] = true
		return nil
	}
	return e.walkSuperuser(typeName, relation, path, visiting, paths)
}

// ValidateSuperuserDependency pins the currently reviewed org_creator path.
func ValidateSuperuserDependency(model client.ClientWriteAuthorizationModelRequest) error {
	paths, err := SuperuserDependencyPaths(model)
	if err != nil {
		return err
	}
	if len(paths) != 1 || !strings.HasPrefix(paths[0], authz.TypePlatform+":"+authz.RelationOrgCreator+" -> ") || !strings.HasSuffix(paths[0], authz.TypePlatform+":"+authz.RelationSuperuser) {
		return fmt.Errorf("authzmatrix: unmanaged superuser dependencies differ from reviewed org_creator-only path: %v", paths)
	}
	return nil
}
