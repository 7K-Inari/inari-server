package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/types"
)

// ReprojectionOptions bounds event fan-out and injects the sibling service's
// stable document event names without defining a second event contract here.
type ReprojectionOptions struct {
	DocumentEventTypes   []string
	OrganizationPageSize int
	MaxOrganizations     int
}

// ReprojectionHandler maps durable outbox deliveries to current-state projection.
type ReprojectionHandler struct {
	projector      *Projector
	documentEvents []string
	pageSize       int
	maxOrgs        int
}

func NewReprojectionHandler(projector *Projector, options ReprojectionOptions) (*ReprojectionHandler, error) {
	if projector == nil {
		return nil, fmt.Errorf("iam reprojection projector is required")
	}
	if options.OrganizationPageSize == 0 {
		options.OrganizationPageSize = 100
	}
	if options.MaxOrganizations == 0 {
		options.MaxOrganizations = 10000
	}
	if options.OrganizationPageSize <= 0 || options.OrganizationPageSize > 1000 || options.MaxOrganizations <= 0 || options.MaxOrganizations > 100000 {
		return nil, fmt.Errorf("iam reprojection organization bounds are invalid: %+v", options)
	}
	seen := map[string]struct{}{}
	injected := append([]string(nil), options.DocumentEventTypes...)
	options.DocumentEventTypes = nil
	for _, eventType := range injected {
		eventType = strings.TrimSpace(eventType)
		if eventType == "" || len(eventType) > 128 || strings.ContainsAny(eventType, "\r\n\t") {
			return nil, fmt.Errorf("iam reprojection document event type is invalid")
		}
		if _, duplicate := seen[eventType]; duplicate {
			continue
		}
		seen[eventType] = struct{}{}
	}
	for eventType := range seen {
		options.DocumentEventTypes = append(options.DocumentEventTypes, eventType)
	}
	sort.Strings(options.DocumentEventTypes)
	return &ReprojectionHandler{projector: projector, documentEvents: options.DocumentEventTypes, pageSize: options.OrganizationPageSize, maxOrgs: options.MaxOrganizations}, nil
}

func (h *ReprojectionHandler) EventTypes() []string {
	events := []string{
		types.EventTenantCreated, types.EventTenantDeleting, types.EventTenantRestored, types.EventTenantDeleted,
		types.EventTeamCreated, types.EventTeamDeleted, types.EventMembershipAdded, types.EventMembershipRemoved,
		EventOrganizationMemberAdded, EventOrganizationMemberRemoved, EventRoleBindingDeactivated, EventRoleBindingRestored,
		types.EventClusterCreated, types.EventClusterRegistered, types.EventClusterRevoked, types.EventClusterCordoned,
		types.EventClusterUncordoned, types.EventClusterDecommissioned, types.EventClusterDeleted, types.EventCapabilitiesIngested,
		types.EventCatalogItemUpserted,
		types.EventInstanceCreated, types.EventInstanceUpdated, types.EventInstanceDeleted, types.EventInstanceStatus,
		types.EventInstanceUpgraded, types.EventInstanceRolledBack,
		types.EventAddonAdopted, types.EventAddonUpdated, types.EventAddonDeleted,
		types.EventCloudAccountRegistered, types.EventCloudAccountDeregistered,
		types.EventPolicyPackCreated, types.EventPolicyPackAssigned, types.EventPolicyPackUnassigned, types.EventPolicyPackDeleted,
		types.EventClusterSetCreated, types.EventClusterSetDeleted, types.EventExtensionRegistered, types.EventExtensionUnregistered,
		types.EventRolloutCreated, types.EventDriftDetected, types.EventDriftResolved,
		types.EventSecretStoreCreated, types.EventSecretStoreUpdated, types.EventSecretStoreDeleted,
		types.EventNotificationEndpointCreated, types.EventNotificationEndpointUpdated, types.EventNotificationEndpointDeleted,
		types.EventTenantZoneRequested, types.EventTenantZoneClosed,
		types.EventScaffoldRunCreated, types.EventScaffoldRunReaped,
		types.EventResourceTargetCreated, types.EventResourceTargetUpdated, types.EventResourceTargetDeleted,
		types.EventApprovalRequested,
	}
	if h != nil {
		events = append(events, h.documentEvents...)
	}
	sort.Strings(events)
	return compactProjectionStrings(events)
}

func (h *ReprojectionHandler) ReprojectOrganization(ctx context.Context, orgID string) (ProjectionReport, error) {
	if _, err := organizationToken(orgID); err != nil {
		return ProjectionReport{}, err
	}
	return h.projector.ReconcileOrganization(ctx, orgID)
}

func (h *ReprojectionHandler) Handle(ctx context.Context, event *types.OutboxEvent) error {
	if event == nil {
		return audit.Permanent(fmt.Errorf("iam reprojection event is nil"))
	}
	if event.EventType == types.EventCatalogItemUpserted {
		orgID, global, err := catalogReprojectionScope(event)
		if err != nil {
			return audit.Permanent(err)
		}
		if global {
			return h.reprojectAllOrganizations(ctx)
		}
		return h.reprojectEventOrganization(ctx, orgID, event.EventType)
	}
	if event.EventType == types.EventCapabilitiesIngested {
		var payload types.CapabilitiesIngestedPayload
		if err := json.Unmarshal(event.Payload, &payload); err != nil {
			return audit.Permanent(err)
		}
		if payload.OrgID != event.OrgID {
			return audit.Permanent(fmt.Errorf("iam reprojection capability org mismatch"))
		}
	}
	if _, err := organizationToken(event.OrgID); err != nil {
		return audit.Permanent(fmt.Errorf("iam reprojection event has invalid organization: %w", err))
	}
	return h.reprojectEventOrganization(ctx, event.OrgID, event.EventType)
}

func (h *ReprojectionHandler) reprojectEventOrganization(ctx context.Context, orgID, eventType string) error {
	_, err := h.projector.ReconcileOrganization(ctx, orgID)
	if eventType == types.EventTenantDeleted && errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func (h *ReprojectionHandler) reprojectAllOrganizations(ctx context.Context) error {
	after := ""
	processed := 0
	for {
		organizations, err := listProjectionOrganizations(ctx, h.projector.store, after, h.pageSize)
		if err != nil {
			return err
		}
		for _, orgID := range organizations {
			processed++
			if processed > h.maxOrgs {
				return fmt.Errorf("%w: global reprojection exceeds %d organizations", ErrCompilerLimit, h.maxOrgs)
			}
			if _, err := h.projector.ReconcileOrganization(ctx, orgID); err != nil {
				return fmt.Errorf("reproject organization %s: %w", orgID, err)
			}
			after = orgID
		}
		if len(organizations) < h.pageSize {
			return nil
		}
	}
}

func catalogReprojectionScope(event *types.OutboxEvent) (string, bool, error) {
	var payload types.CatalogItemPayload
	if err := json.Unmarshal(event.Payload, &payload); err != nil {
		return "", false, err
	}
	if event.OrgID == "platform" && payload.OrgID == "" {
		return "", true, nil
	}
	if _, err := organizationToken(event.OrgID); err != nil {
		return "", false, err
	}
	if payload.OrgID != event.OrgID {
		return "", false, fmt.Errorf("iam reprojection catalog org mismatch")
	}
	return event.OrgID, false, nil
}

func compactProjectionStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}

var _ audit.Handler = (*ReprojectionHandler)(nil)
