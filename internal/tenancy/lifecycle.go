package tenancy

import (
	"context"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/iam"
)

func (s *Service) iamLifecycle() (*iam.Lifecycle, error) {
	return iam.NewLifecycle(s.db, s.audit)
}

// assertLegacyAdminAfterRemoval preserves the existing V1 tenant.admin
// lifecycle invariant while its consumers are being retired. This is not a
// request authorization decision or a V1↔V2 translation.
func (s *Store) assertLegacyAdminAfterRemoval(ctx context.Context, q db.Querier, orgID, userID, teamID string, organizationRemoval bool) error {
	retainedMembership := "tm.user_id<>$2"
	args := []any{orgID, userID}
	if !organizationRemoval {
		// Removing one team must not hide the same user's other admin teams.
		retainedMembership = "(tm.user_id<>$2 OR tm.team_id<>$3)"
		args = append(args, teamID)
	}
	query := `SELECT EXISTS(
		SELECT 1 FROM teams t JOIN roles r ON r.id=t.role_id
		WHERE t.org_id=$1 AND t.deleted_at IS NULL AND r.permissions @> '["tenant.admin"]'::jsonb
		  AND EXISTS (
		    SELECT 1 FROM team_memberships tm
		    JOIN organization_members om ON om.org_id=tm.org_id AND om.user_id=tm.user_id AND om.removed_at IS NULL
		    WHERE tm.org_id=t.org_id AND tm.team_id=t.id AND ` + retainedMembership + `
		  ))`
	var holds bool
	if err := q.QueryRow(ctx, query, args...).Scan(&holds); err != nil {
		return err
	}
	if !holds {
		return fmt.Errorf("%w: removal would leave no active V1 administrator", ErrAdminGuardrail)
	}
	return nil
}

type organizationMemberLifecyclePayload struct {
	OrgID          string `json:"orgId"`
	UserID         string `json:"userId"`
	Actor          string `json:"actor"`
	PolicyRevision int64  `json:"policyRevision,omitempty"`
}
