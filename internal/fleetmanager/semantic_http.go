package fleetmanager

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticHandler is the unregistered ModelV2 fleet REST adapter.
type SemanticHandler struct {
	semantic   *SemanticService
	tenants    TenantResolver
	authorizer authz.SemanticAuthorizer
}

func NewSemanticHandler(svc *Service, tenants TenantResolver, authorizer authz.SemanticAuthorizer, catalog SemanticCatalog, registrationOnly ...bool) (*SemanticHandler, error) {
	if len(registrationOnly) > 1 {
		return nil, errors.New("fleetmanager: invalid registration mode")
	}
	if len(registrationOnly) == 1 && registrationOnly[0] {
		return &SemanticHandler{}, nil
	}
	semantic, err := NewSemanticService(svc, authorizer, catalog)
	if err != nil {
		return nil, err
	}
	return &SemanticHandler{semantic: semantic, tenants: tenants, authorizer: authorizer}, nil
}

func (h *SemanticHandler) authorize(ctx context.Context, slug string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	return orgauth.AuthorizeSemantic(ctx, h.tenants, h.authorizer, slug, action)
}

func (h *SemanticHandler) subject(org *types.Organization, id *authn.Identity) authz.Subject {
	return authz.Subject{OrgID: authz.OrgID(org.ID), UserID: id.Subject}
}

func fleetOperation(id, method, path, summary string) huma.Operation {
	return huma.Operation{OperationID: id, Method: method, Path: path, Summary: summary, Security: httpserver.SecurityRequirement()}
}

func (h *SemanticHandler) RegisterRoutes(api huma.API) {
	createClusterSet := fleetOperation("createClusterSet", http.MethodPost, "/api/v1/tenants/{org}/cluster-sets", "Create a cluster set")
	createClusterSet.Errors = []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict}
	huma.Register(api, createClusterSet, h.createClusterSet)
	huma.Register(api, fleetOperation("listClusterSets", http.MethodGet, "/api/v1/tenants/{org}/cluster-sets", "List cluster sets"), h.listClusterSets)
	huma.Register(api, fleetOperation("getClusterSet", http.MethodGet, "/api/v1/tenants/{org}/cluster-sets/{id}", "Get a cluster set"), h.getClusterSet)
	huma.Register(api, fleetOperation("deleteClusterSet", http.MethodDelete, "/api/v1/tenants/{org}/cluster-sets/{id}", "Delete a cluster set"), h.deleteClusterSet)
	huma.Register(api, fleetOperation("listClusterSetMembers", http.MethodGet, "/api/v1/tenants/{org}/cluster-sets/{id}/members", "Resolve cluster set members"), h.clusterSetMembers)
	huma.Register(api, fleetOperation("createRollout", http.MethodPost, "/api/v1/tenants/{org}/rollouts", "Create a staged fleet rollout"), h.createRollout)
	huma.Register(api, fleetOperation("listRollouts", http.MethodGet, "/api/v1/tenants/{org}/rollouts", "List rollouts"), h.listRollouts)
	huma.Register(api, fleetOperation("getRollout", http.MethodGet, "/api/v1/tenants/{org}/rollouts/{id}", "Get a rollout"), h.getRollout)
	huma.Register(api, fleetOperation("startRollout", http.MethodPost, "/api/v1/tenants/{org}/rollouts/{id}/start", "Start a rollout"), h.startRollout)
	huma.Register(api, fleetOperation("stopRollout", http.MethodPost, "/api/v1/tenants/{org}/rollouts/{id}/stop", "Stop (pause) a rollout"), h.stopRollout)
	huma.Register(api, fleetOperation("resumeRollout", http.MethodPost, "/api/v1/tenants/{org}/rollouts/{id}/resume", "Resume a paused rollout"), h.resumeRollout)
	huma.Register(api, fleetOperation("rollbackRollout", http.MethodPost, "/api/v1/tenants/{org}/rollouts/{id}/rollback", "Roll back to a previous version"), h.rollbackRollout)
	huma.Register(api, fleetOperation("listRolloutTargets", http.MethodGet, "/api/v1/tenants/{org}/rollouts/{id}/targets", "List rollout target status for a stage"), h.rolloutTargets)
	huma.Register(api, fleetOperation("setAgentChannel", http.MethodPut, "/api/v1/tenants/{org}/cluster-sets/{id}/channels/{channel}", "Pin desired agent version for a channel"), h.setAgentChannel)
	huma.Register(api, fleetOperation("listAgentChannels", http.MethodGet, "/api/v1/tenants/{org}/agent-channels", "List agent channel pins"), h.listAgentChannels)
	huma.Register(api, fleetOperation("listDrift", http.MethodGet, "/api/v1/tenants/{org}/drift", "List drift events"), h.listDrift)
	huma.Register(api, fleetOperation("bulkQueryClusters", http.MethodPost, "/api/v1/tenants/{org}/bulk/clusters:query", "Label query across the fleet"), h.bulkQueryClusters)
	huma.Register(api, fleetOperation("bulkDecideApprovals", http.MethodPost, "/api/v1/tenants/{org}/bulk/approvals:decide", "Bulk approve/reject approvals"), h.bulkDecideApprovals)
	huma.Register(api, fleetOperation("bulkAssignPolicy", http.MethodPost, "/api/v1/tenants/{org}/bulk/policy:assign", "Bulk assign a policy pack to cluster sets"), h.bulkAssignPolicy)
	huma.Register(api, fleetOperation("bulkPinCatalog", http.MethodPost, "/api/v1/tenants/{org}/bulk/catalog:pin", "Bulk pin catalog items to a version"), h.bulkPinCatalog)
}

func (h *SemanticHandler) createClusterSet(ctx context.Context, in *createClusterSetInput) (*clusterSetOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "fleet.cluster_sets.manage")
	if err != nil {
		return nil, err
	}
	set, err := h.semantic.svc.CreateClusterSet(ctx, id.Subject, org.ID, in.Body.Name, in.Body.LabelSelector)
	if err != nil {
		return nil, mapErr(err)
	}
	out := &clusterSetOutput{}
	out.Body.ClusterSet = *set
	return out, nil
}

type semanticFleetListInput struct {
	Org    string `path:"org"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor string `query:"cursor" maxLength:"2048"`
}

type semanticSetListOutput struct {
	Body struct {
		ClusterSets []types.ClusterSet `json:"clusterSets"`
		NextCursor  string             `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) listClusterSets(ctx context.Context, in *semanticFleetListInput) (*semanticSetListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	items, next, err := h.semantic.List(ctx, h.subject(org, id), org.ID, SemanticListOptions{Kind: "cluster_set", Limit: in.Limit, Cursor: in.Cursor})
	if err != nil {
		return nil, err
	}
	out := &semanticSetListOutput{}
	for _, item := range items {
		out.Body.ClusterSets = append(out.Body.ClusterSets, item.(types.ClusterSet))
	}
	out.Body.NextCursor = next
	return out, nil
}

func (h *SemanticHandler) getClusterSet(ctx context.Context, in *clusterSetIDInput) (*clusterSetOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	set, err := h.semantic.CheckSet(ctx, h.subject(org, id), org.ID, in.ID, "fleet.cluster_sets.read")
	if err != nil {
		return nil, mapErr(err)
	}
	out := &clusterSetOutput{}
	out.Body.ClusterSet = *set
	return out, nil
}

func (h *SemanticHandler) deleteClusterSet(ctx context.Context, in *clusterSetIDInput) (*struct{}, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckSet(ctx, h.subject(org, id), org.ID, in.ID, "fleet.cluster_sets.manage"); err != nil {
		return nil, mapErr(err)
	}
	if err := h.semantic.svc.DeleteClusterSet(ctx, id.Subject, org.ID, in.ID); err != nil {
		return nil, mapErr(err)
	}
	return nil, nil
}

type semanticMembersInput struct {
	Org    string `path:"org"`
	ID     string `path:"id"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor string `query:"cursor" maxLength:"2048"`
}

type semanticMembersOutput struct {
	Body struct {
		Clusters   []types.Cluster `json:"clusters"`
		NextCursor string          `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) clusterSetMembers(ctx context.Context, in *semanticMembersInput) (*semanticMembersOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	set, err := h.semantic.CheckSet(ctx, h.subject(org, id), org.ID, in.ID, "fleet.cluster_sets.read")
	if err != nil {
		return nil, mapErr(err)
	}
	items, next, err := h.semantic.List(ctx, h.subject(org, id), org.ID, SemanticListOptions{Kind: "cluster", Limit: in.Limit, Cursor: in.Cursor})
	if err != nil {
		return nil, err
	}
	out := &semanticMembersOutput{}
	for _, item := range items {
		cluster := item.(types.Cluster)
		if MatchesSelector(cluster.Labels, set.LabelSelector) {
			out.Body.Clusters = append(out.Body.Clusters, cluster)
		}
	}
	out.Body.NextCursor = next
	return out, nil
}

func (h *SemanticHandler) createRollout(ctx context.Context, in *createRolloutInput) (*rolloutOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "fleet.rollouts.manage")
	if err != nil {
		return nil, err
	}
	rollout, err := h.semantic.svc.CreateRollout(ctx, id.Subject, org.ID, CreateRolloutInput{Name: in.Body.Name, Kind: in.Body.Kind, TargetRef: in.Body.TargetRef, DesiredVersion: in.Body.DesiredVersion, Stages: in.Body.Stages})
	if err != nil {
		return nil, mapErr(err)
	}
	out := &rolloutOutput{}
	out.Body.Rollout = *rollout
	return out, nil
}

type semanticRolloutListOutput struct {
	Body struct {
		Rollouts   []types.Rollout `json:"rollouts"`
		NextCursor string          `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) listRollouts(ctx context.Context, in *semanticFleetListInput) (*semanticRolloutListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	items, next, err := h.semantic.List(ctx, h.subject(org, id), org.ID, SemanticListOptions{Kind: "rollout", Limit: in.Limit, Cursor: in.Cursor})
	if err != nil {
		return nil, err
	}
	out := &semanticRolloutListOutput{}
	for _, item := range items {
		out.Body.Rollouts = append(out.Body.Rollouts, item.(types.Rollout))
	}
	out.Body.NextCursor = next
	return out, nil
}

func (h *SemanticHandler) getRollout(ctx context.Context, in *rolloutIDInput) (*rolloutOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	rollout, err := h.semantic.CheckRollout(ctx, h.subject(org, id), org.ID, in.ID, "fleet.rollouts.read")
	if err != nil {
		return nil, mapErr(err)
	}
	out := &rolloutOutput{}
	out.Body.Rollout = *rollout
	return out, nil
}

func (h *SemanticHandler) startRollout(ctx context.Context, in *rolloutIDInput) (*rolloutOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckRollout(ctx, h.subject(org, id), org.ID, in.ID, "fleet.rollouts.manage"); err != nil {
		return nil, mapErr(err)
	}
	rollout, err := h.semantic.svc.StartRollout(ctx, id.Subject, org.ID, in.ID)
	if err != nil {
		return nil, mapErr(err)
	}
	out := &rolloutOutput{}
	out.Body.Rollout = *rollout
	return out, nil
}

func (h *SemanticHandler) stopRollout(ctx context.Context, in *rolloutIDInput) (*rolloutOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckRollout(ctx, h.subject(org, id), org.ID, in.ID, "fleet.rollouts.manage"); err != nil {
		return nil, mapErr(err)
	}
	rollout, err := h.semantic.svc.StopRollout(ctx, id.Subject, org.ID, in.ID)
	if err != nil {
		return nil, mapErr(err)
	}
	out := &rolloutOutput{}
	out.Body.Rollout = *rollout
	return out, nil
}

func (h *SemanticHandler) resumeRollout(ctx context.Context, in *rolloutIDInput) (*rolloutOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckRollout(ctx, h.subject(org, id), org.ID, in.ID, "fleet.rollouts.manage"); err != nil {
		return nil, mapErr(err)
	}
	rollout, err := h.semantic.svc.ResumeRollout(ctx, id.Subject, org.ID, in.ID)
	if err != nil {
		return nil, mapErr(err)
	}
	out := &rolloutOutput{}
	out.Body.Rollout = *rollout
	return out, nil
}

func (h *SemanticHandler) rollbackRollout(ctx context.Context, in *rollbackInput) (*rolloutOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckRollout(ctx, h.subject(org, id), org.ID, in.ID, "fleet.rollouts.manage"); err != nil {
		return nil, mapErr(err)
	}
	rollout, err := h.semantic.svc.Rollback(ctx, id.Subject, org.ID, in.ID, in.Body.ToVersion)
	if err != nil {
		return nil, mapErr(err)
	}
	out := &rolloutOutput{}
	out.Body.Rollout = *rollout
	return out, nil
}

type semanticTargetsInput struct {
	Org    string `path:"org"`
	ID     string `path:"id"`
	Stage  int    `query:"stage"`
	Limit  int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor string `query:"cursor" maxLength:"2048"`
}

type semanticTargetsOutput struct {
	Body struct {
		Targets    []types.RolloutTarget `json:"targets"`
		NextCursor string                `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) rolloutTargets(ctx context.Context, in *semanticTargetsInput) (*semanticTargetsOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	subject := h.subject(org, id)
	if _, err := h.semantic.CheckRollout(ctx, subject, org.ID, in.ID, "fleet.rollouts.read"); err != nil {
		return nil, mapErr(err)
	}
	items, next, err := h.semantic.List(ctx, subject, org.ID, SemanticListOptions{Kind: "rollout_target", RolloutID: in.ID, Stage: in.Stage, Limit: in.Limit, Cursor: in.Cursor})
	if err != nil {
		return nil, err
	}
	out := &semanticTargetsOutput{}
	for _, item := range items {
		target := item.(types.RolloutTarget)
		if err := h.semantic.CheckCluster(ctx, subject, org.ID, target.ClusterID, "clusters.clusters.read"); errors.Is(err, ErrNotFound) {
			continue
		} else if err != nil {
			return nil, err
		}
		out.Body.Targets = append(out.Body.Targets, target)
	}
	out.Body.NextCursor = next
	return out, nil
}

func (h *SemanticHandler) setAgentChannel(ctx context.Context, in *setChannelInput) (*channelOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	if _, err := h.semantic.CheckSet(ctx, h.subject(org, id), org.ID, in.ID, "fleet.cluster_sets.manage"); err != nil {
		return nil, mapErr(err)
	}
	channel, err := h.semantic.svc.SetAgentChannel(ctx, id.Subject, org.ID, in.ID, in.Channel, in.Body.DesiredAgentVersion)
	if err != nil {
		return nil, mapErr(err)
	}
	out := &channelOutput{}
	out.Body.Channel = *channel
	return out, nil
}

type semanticChannelListOutput struct {
	Body struct {
		Channels   []types.AgentChannel `json:"channels"`
		NextCursor string               `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) listAgentChannels(ctx context.Context, in *semanticFleetListInput) (*semanticChannelListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	items, next, err := h.semantic.List(ctx, h.subject(org, id), org.ID, SemanticListOptions{Kind: "agent_channel", Limit: in.Limit, Cursor: in.Cursor})
	if err != nil {
		return nil, err
	}
	out := &semanticChannelListOutput{}
	for _, item := range items {
		out.Body.Channels = append(out.Body.Channels, item.(types.AgentChannel))
	}
	out.Body.NextCursor = next
	return out, nil
}

type semanticDriftListInput struct {
	Org       string `path:"org"`
	ClusterID string `query:"clusterId"`
	Status    string `query:"status"`
	Limit     int    `query:"limit" minimum:"1" maximum:"100" default:"50"`
	Cursor    string `query:"cursor" maxLength:"2048"`
}

type semanticDriftListOutput struct {
	Body struct {
		DriftEvents []types.DriftEvent `json:"driftEvents"`
		NextCursor  string             `json:"nextCursor,omitempty"`
	}
}

func (h *SemanticHandler) listDrift(ctx context.Context, in *semanticDriftListInput) (*semanticDriftListOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	items, next, err := h.semantic.List(ctx, h.subject(org, id), org.ID, SemanticListOptions{Kind: "drift_event", ClusterID: in.ClusterID, Status: in.Status, Limit: in.Limit, Cursor: in.Cursor})
	if err != nil {
		return nil, err
	}
	out := &semanticDriftListOutput{}
	for _, item := range items {
		out.Body.DriftEvents = append(out.Body.DriftEvents, item.(types.DriftEvent))
	}
	out.Body.NextCursor = next
	return out, nil
}

func (h *SemanticHandler) bulkQueryClusters(ctx context.Context, in *bulkQueryInput) (*membersOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	out := &membersOutput{}
	options := SemanticListOptions{Kind: "cluster", Limit: 100}
	for work := 0; ; {
		work += options.Limit
		if work > 1000 {
			return nil, errors.New("fleetmanager: bulk cluster query work exceeds 1000")
		}
		items, next, err := h.semantic.List(ctx, h.subject(org, id), org.ID, options)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			cluster := item.(types.Cluster)
			if MatchesSelector(cluster.Labels, in.Body.LabelSelector) {
				out.Body.Clusters = append(out.Body.Clusters, cluster)
			}
		}
		if next == "" {
			break
		}
		options.Cursor = next
	}
	return out, nil
}

func (h *SemanticHandler) bulkDecideApprovals(ctx context.Context, in *bulkDecideInput) (*bulkResultsOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	results, err := h.semantic.BulkDecide(ctx, h.subject(org, id), org.ID, id.Subject, in.Body.ApprovalIDs, in.Body.Approve, in.Body.Reason)
	if err != nil {
		return nil, mapErr(err)
	}
	out := &bulkResultsOutput{}
	out.Body.Results = results
	return out, nil
}

func (h *SemanticHandler) bulkAssignPolicy(ctx context.Context, in *bulkAssignPolicyInput) (*bulkResultsOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	results, err := h.semantic.BulkAssign(ctx, h.subject(org, id), org.ID, id.Subject, in.Body.PackID, in.Body.ClusterSetIDs)
	if err != nil {
		return nil, mapErr(err)
	}
	out := &bulkResultsOutput{}
	out.Body.Results = results
	return out, nil
}

func (h *SemanticHandler) bulkPinCatalog(ctx context.Context, in *bulkPinCatalogInput) (*bulkResultsOutput, error) {
	org, id, err := h.authorize(ctx, in.Org, "organization.read")
	if err != nil {
		return nil, err
	}
	results, err := h.semantic.BulkPin(ctx, h.subject(org, id), org.ID, in.Body.ItemIDs, in.Body.Version)
	if err != nil {
		return nil, mapErr(err)
	}
	out := &bulkResultsOutput{}
	out.Body.Results = results
	return out, nil
}
