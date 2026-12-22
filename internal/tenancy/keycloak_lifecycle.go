package tenancy

import (
	"context"
	"errors"
	"fmt"
	"time"
)

type groupIDResolver interface {
	GroupID(context.Context, string) (string, error)
}

type groupIDDeleter interface {
	DeleteGroupByID(context.Context, string) error
}

// ReconcileKeycloakIntent processes one durable external side effect. Claim
// and outcome transactions are short and never wrap Admin REST I/O.
func (s *Service) ReconcileKeycloakIntent(ctx context.Context, owner string, lease time.Duration) (bool, error) {
	intent, err := s.store.ClaimNextKeycloakIntent(ctx, s.db, owner, lease)
	if err != nil || intent == nil {
		return false, err
	}
	if intent.ExpectedResourceID == "" {
		completed, err := s.store.CompleteKeycloakIntent(ctx, s.db.Pool, intent.ID, intent.ClaimToken)
		return true, completionResult(intent.ID, completed, err)
	}
	deleter, ok := s.idp.(groupIDDeleter)
	if !ok {
		return true, errors.New("tenancy: identity provider cannot delete groups by id")
	}
	if err := deleter.DeleteGroupByID(ctx, intent.ExpectedResourceID); err != nil {
		next := time.Now().Add(time.Second)
		if failErr := s.store.FailKeycloakIntent(ctx, s.db.Pool, intent.ID, intent.ClaimToken, err.Error(), next); failErr != nil {
			return true, errors.Join(err, failErr)
		}
		return true, fmt.Errorf("tenancy: reconcile delete-group intent %s: %w", intent.ID, err)
	}
	completed, err := s.store.CompleteKeycloakIntent(ctx, s.db.Pool, intent.ID, intent.ClaimToken)
	return true, completionResult(intent.ID, completed, err)
}

func completionResult(id string, completed bool, err error) error {
	if err != nil {
		return err
	}
	if !completed {
		return fmt.Errorf("tenancy: delete-group intent %s claim was lost", id)
	}
	return nil
}

// ReconcileKeycloakIntents processes a bounded backlog.
func (s *Service) ReconcileKeycloakIntents(ctx context.Context, owner string, lease time.Duration) (int, error) {
	processed := 0
	for processed < 100 {
		ok, err := s.ReconcileKeycloakIntent(ctx, owner, lease)
		if !ok {
			return processed, nil
		}
		processed++
		if err != nil {
			return processed, err
		}
	}
	return processed, nil
}
