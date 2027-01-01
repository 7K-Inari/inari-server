-- +goose Up
-- Inari v1 empty-database baseline. Legacy databases are rejected by db.Migrate
-- before goose runs; this migration intentionally has no upgrade or Down path.

CREATE TABLE organizations (
    id              TEXT PRIMARY KEY,
    slug            TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL,
    keycloak_org_id TEXT NOT NULL UNIQUE,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','deleting','deleted')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id           TEXT PRIMARY KEY,
    email        TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT ''
);

CREATE TABLE roles (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    display_name TEXT NOT NULL,
    description  TEXT NOT NULL DEFAULT '',
    builtin      BOOLEAN NOT NULL DEFAULT false,
    permissions  JSONB NOT NULL DEFAULT '[]',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, name),
    UNIQUE (id, org_id)
);

CREATE TABLE teams (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id              TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    display_name        TEXT NOT NULL DEFAULT '',
    role_id             UUID NOT NULL REFERENCES roles(id),
    keycloak_group_path TEXT NOT NULL UNIQUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at          TIMESTAMPTZ,
    UNIQUE (org_id, name),
    UNIQUE (id, org_id),
    UNIQUE (id, role_id, org_id),
    CONSTRAINT teams_role_org_fkey FOREIGN KEY (role_id, org_id) REFERENCES roles(id, org_id) ON DELETE CASCADE
);

CREATE TABLE memberships (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    org_id  TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id UUID,
    role_id UUID NOT NULL,
    PRIMARY KEY (user_id, org_id, role_id),
    CONSTRAINT memberships_role_org_fkey FOREIGN KEY (role_id, org_id) REFERENCES roles(id, org_id) ON DELETE CASCADE,
    CONSTRAINT memberships_team_org_fkey FOREIGN KEY (team_id, org_id)
        REFERENCES teams(id, org_id) ON DELETE CASCADE
);

CREATE TABLE keycloak_lifecycle_intents (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind                TEXT NOT NULL CHECK (kind = 'delete_group'),
    org_id              TEXT NOT NULL,
    subject_id          TEXT NOT NULL,
    resource_path       TEXT NOT NULL,
    expected_resource_id TEXT NOT NULL DEFAULT '',
    payload             JSONB NOT NULL DEFAULT '{}',
    state               TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','claimed','completed')),
    attempts            INT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    claim_token         UUID,
    leased_by           TEXT,
    lease_expires_at    TIMESTAMPTZ,
    last_error          TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at        TIMESTAMPTZ,
    UNIQUE (kind, subject_id),
    CONSTRAINT keycloak_intent_terminal_fields CHECK (
        (state = 'completed' AND completed_at IS NOT NULL)
        OR (state <> 'completed' AND completed_at IS NULL)
    )
);

CREATE UNIQUE INDEX keycloak_lifecycle_intents_active_path_idx
    ON keycloak_lifecycle_intents (kind, resource_path) WHERE state <> 'completed';
CREATE INDEX keycloak_lifecycle_intents_eligible_idx
    ON keycloak_lifecycle_intents (next_attempt_at, id) WHERE state = 'pending';
CREATE INDEX keycloak_lifecycle_intents_retention_idx
    ON keycloak_lifecycle_intents (completed_at, id) WHERE state = 'completed';

-- Audit and outbox rows deliberately have no organization FK: archival,
-- retention and replay own their lifetime independently of tenant cascades.
CREATE TABLE audit_events (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        TEXT NOT NULL,
    actor         TEXT NOT NULL,
    actor_class   TEXT NOT NULL DEFAULT 'unknown' CHECK (actor_class IN ('human','machine','unknown')),
    impersonator  TEXT,
    action        TEXT NOT NULL,
    object_type   TEXT NOT NULL,
    object_id     TEXT NOT NULL,
    payload       JSONB,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (id, org_id)
);

CREATE INDEX audit_events_org_created_id_idx ON audit_events (org_id, created_at DESC, id);
CREATE INDEX audit_events_retention_idx ON audit_events (created_at, id);

-- +goose StatementBegin
CREATE FUNCTION reject_audit_mutation() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('audit.allow_delete', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER audit_events_no_update BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();

CREATE TABLE outbox (
    id           BIGSERIAL PRIMARY KEY,
    org_id       TEXT NOT NULL,
    event_type   TEXT NOT NULL,
    payload      JSONB NOT NULL,
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (id, org_id)
);

CREATE INDEX outbox_retention_idx ON outbox (occurred_at, id);

CREATE TABLE outbox_deliveries (
    outbox_event_id BIGINT NOT NULL REFERENCES outbox(id) ON DELETE CASCADE,
    handler_name    TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','claimed','retry','delivered','dead_letter')),
    attempts        INT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    claim_token     UUID,
    leased_by       TEXT,
    leased_at       TIMESTAMPTZ,
    lease_expires_at TIMESTAMPTZ,
    last_error      TEXT NOT NULL DEFAULT '',
    completed_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (outbox_event_id, handler_name),
    CONSTRAINT outbox_delivery_claim_fields CHECK (
        (status = 'claimed' AND claim_token IS NOT NULL AND leased_by IS NOT NULL
            AND leased_at IS NOT NULL AND lease_expires_at IS NOT NULL)
        OR (status <> 'claimed' AND claim_token IS NULL AND leased_by IS NULL
            AND leased_at IS NULL AND lease_expires_at IS NULL)),
    CONSTRAINT outbox_delivery_terminal_fields CHECK (
        (status IN ('delivered','dead_letter') AND completed_at IS NOT NULL)
        OR (status NOT IN ('delivered','dead_letter') AND completed_at IS NULL))
);

CREATE INDEX outbox_deliveries_eligible_idx
    ON outbox_deliveries (handler_name, next_attempt_at, outbox_event_id)
    WHERE status IN ('pending','retry');
CREATE INDEX outbox_deliveries_lease_expiry_idx
    ON outbox_deliveries (lease_expires_at) WHERE status = 'claimed';
CREATE INDEX outbox_deliveries_handler_status_idx
    ON outbox_deliveries (handler_name, status, next_attempt_at, outbox_event_id);
CREATE INDEX outbox_deliveries_terminal_retention_idx
    ON outbox_deliveries (completed_at, outbox_event_id)
    WHERE status IN ('delivered','dead_letter');

CREATE TABLE tenant_git_repos (
    id            TEXT PRIMARY KEY,
    org_id        TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    repo          TEXT NOT NULL,
    provider      TEXT NOT NULL DEFAULT 'github',
    scope         TEXT NOT NULL DEFAULT 'team' CHECK (scope IN ('platform', 'team')),
    team_id       UUID,
    commit_policy TEXT NOT NULL DEFAULT 'direct',
    base_branch   TEXT NOT NULL DEFAULT 'main',
    is_default    BOOLEAN NOT NULL DEFAULT FALSE,
    github_app_id              BIGINT,
    github_app_installation_id BIGINT,
    github_app_key_secret      TEXT,
    github_app_key_key         TEXT,
    github_app_api_base        TEXT,
    webhook_secret_enc  BYTEA,
    webhook_dek_enc     BYTEA,
    webhook_external_id TEXT,
    webhook_url         TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, name),
    UNIQUE (org_id, repo),
    UNIQUE (id, org_id),
    CONSTRAINT tenant_git_repo_team_org_fkey FOREIGN KEY (team_id, org_id)
        REFERENCES teams(id, org_id) ON DELETE SET NULL (team_id),
    CONSTRAINT tenant_git_repo_app_all_or_none CHECK (
        (github_app_id IS NULL AND github_app_installation_id IS NULL
            AND github_app_key_secret IS NULL AND github_app_key_key IS NULL)
        OR (github_app_id IS NOT NULL AND github_app_installation_id IS NOT NULL
            AND github_app_key_secret IS NOT NULL AND github_app_key_key IS NOT NULL)),
    CONSTRAINT tenant_git_repo_api_base_requires_app CHECK (
        github_app_api_base IS NULL OR github_app_id IS NOT NULL),
    CONSTRAINT tenant_git_repo_team_scope CHECK (scope = 'team' OR team_id IS NULL),
    CONSTRAINT tenant_git_repo_webhook_secret_all_or_none CHECK (
        (webhook_secret_enc IS NULL AND webhook_dek_enc IS NULL)
        OR (webhook_secret_enc IS NOT NULL AND webhook_dek_enc IS NOT NULL))
);

CREATE UNIQUE INDEX one_default_repo_per_org ON tenant_git_repos (org_id) WHERE is_default;
CREATE UNIQUE INDEX tenant_git_repos_repo_provider_key ON tenant_git_repos (lower(repo), provider);
CREATE INDEX tenant_git_repos_org_idx ON tenant_git_repos (org_id);
CREATE INDEX tenant_git_repos_team_idx ON tenant_git_repos (team_id) WHERE team_id IS NOT NULL;

-- Only genuine organization-level settings remain here. Repository targets and
-- credential references live exclusively in tenant_git_repos.
CREATE TABLE tenant_git_configs (
    org_id                TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    scaffold_git_org      TEXT,
    user_template_fallback TEXT NOT NULL DEFAULT 'block'
                          CHECK (user_template_fallback IN ('block', 'platform_app'))
);

CREATE TYPE cluster_state AS ENUM (
    'pending_approval', 'pending_registration', 'active', 'degraded', 'revoked',
    'cordoned', 'decommissioned');

CREATE TABLE clusters (
    id                  TEXT PRIMARY KEY,
    org_id              TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    kubernetes_version  TEXT NOT NULL DEFAULT '',
    labels              JSONB NOT NULL DEFAULT '{}',
    keycloak_client_id  TEXT NOT NULL DEFAULT '',
    state               cluster_state NOT NULL DEFAULT 'pending_registration',
    capability_checksum TEXT NOT NULL DEFAULT '',
    connected_at        TIMESTAMPTZ,
    last_seen_at        TIMESTAMPTZ,
    distribution        TEXT NOT NULL DEFAULT '',
    oidc_issuer_url     TEXT NOT NULL DEFAULT '',
    agent_version       TEXT NOT NULL DEFAULT '',
    baseline_repo_id    TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, name),
    UNIQUE (id, org_id),
    CONSTRAINT clusters_baseline_repo_org_fkey FOREIGN KEY (baseline_repo_id, org_id)
        REFERENCES tenant_git_repos(id, org_id) ON DELETE SET NULL (baseline_repo_id)
);

CREATE INDEX clusters_baseline_repo_idx ON clusters (baseline_repo_id) WHERE baseline_repo_id IS NOT NULL;

CREATE TABLE registration_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cluster_id  TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_by  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX registration_tokens_cluster_idx ON registration_tokens (cluster_id);

CREATE TYPE capability_kind AS ENUM (
    'crd', 'olm-csv', 'crossplane-xrd', 'crossplane-provider', 'kro-rgd',
    'helm-release', 'cluster-addon', 'cluster-metadata');
CREATE TYPE management_mode AS ENUM ('adopt', 'observe-only', 'ignore');

CREATE TABLE capabilities (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cluster_id      TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    kind            capability_kind NOT NULL,
    name            TEXT NOT NULL,
    "group"         TEXT NOT NULL DEFAULT '',
    version         TEXT NOT NULL DEFAULT '',
    schema          JSONB,
    ui_hints        JSONB,
    management_mode management_mode NOT NULL DEFAULT 'observe-only',
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at      TIMESTAMPTZ,
    UNIQUE (cluster_id, kind, "group", name, version)
);

CREATE TYPE command_status AS ENUM ('pending', 'delivered', 'acked', 'nacked');

CREATE TABLE agent_commands (
    id          TEXT PRIMARY KEY,
    cluster_id  TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    type        TEXT NOT NULL,
    payload     JSONB NOT NULL,
    status      command_status NOT NULL DEFAULT 'pending',
    attempts    INT NOT NULL DEFAULT 0,
    result_message TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (id, cluster_id)
);

CREATE INDEX agent_commands_pending_idx ON agent_commands (cluster_id, created_at)
    WHERE status IN ('pending', 'delivered');

CREATE TABLE agent_sessions (
    cluster_id     TEXT PRIMARY KEY REFERENCES clusters(id) ON DELETE CASCADE,
    session_id     UUID NOT NULL UNIQUE,
    owner_instance TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    renewed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL
);

CREATE INDEX agent_sessions_owner_expiry_idx ON agent_sessions (owner_instance, expires_at);

CREATE TYPE catalog_source AS ENUM ('discovered', 'curated', 'platform', 'template');
CREATE TYPE approval_policy AS ENUM ('auto', 'peer', 'platform-admin');

CREATE TABLE catalog_items (
    id              TEXT PRIMARY KEY,
    org_id          TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    source          catalog_source NOT NULL,
    name            TEXT NOT NULL,
    display_name    TEXT NOT NULL DEFAULT '',
    description     TEXT NOT NULL DEFAULT '',
    capability_ref  JSONB,
    oci_ref         TEXT NOT NULL DEFAULT '',
    approval_policy approval_policy NOT NULL DEFAULT 'auto',
    category        TEXT NOT NULL DEFAULT '',
    source_id       TEXT NOT NULL DEFAULT '',
    trust_tier      TEXT NOT NULL DEFAULT '',
    unsigned        BOOLEAN NOT NULL DEFAULT false,
    source_fingerprint TEXT NOT NULL DEFAULT '',
    source_generation BIGINT NOT NULL DEFAULT 0,
    snapshot_present BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE catalog_item_versions (
    id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    item_id  TEXT NOT NULL REFERENCES catalog_items(id) ON DELETE CASCADE,
    version  TEXT NOT NULL,
    channel  TEXT NOT NULL DEFAULT 'stable',
    schema   JSONB,
    ui_hints JSONB,
    payload  JSONB,
    package_version TEXT NOT NULL DEFAULT '',
    artifact_ref    TEXT NOT NULL DEFAULT '',
    artifact_digest TEXT NOT NULL DEFAULT '',
    chart_ref       TEXT NOT NULL DEFAULT '',
    chart_digest    TEXT NOT NULL DEFAULT '',
    snapshot_present BOOLEAN NOT NULL DEFAULT true,
    UNIQUE (item_id, version)
);

-- Catalog visibility wildcards are matching rules, not structural cluster
-- references; application validation owns their cluster semantics.
CREATE TABLE catalog_visibility (
    item_id    TEXT NOT NULL REFERENCES catalog_items(id) ON DELETE CASCADE,
    org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_id TEXT NOT NULL DEFAULT '*',
    PRIMARY KEY (item_id, org_id, cluster_id)
);

CREATE TABLE catalog_pins (
    org_id  TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    item_id TEXT NOT NULL REFERENCES catalog_items(id) ON DELETE CASCADE,
    version TEXT NOT NULL,
    PRIMARY KEY (org_id, item_id)
);

CREATE TABLE catalog_org_visibility (
    org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    item_id    TEXT NOT NULL REFERENCES catalog_items(id) ON DELETE CASCADE,
    visible    BOOLEAN NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, item_id)
);

CREATE INDEX catalog_items_category_idx ON catalog_items (category) WHERE category <> '';
CREATE INDEX catalog_items_org_idx ON catalog_items (org_id) WHERE org_id IS NOT NULL;
CREATE INDEX catalog_items_source_active_idx ON catalog_items (source_id, snapshot_present, name);
CREATE INDEX catalog_items_trust_tier_idx ON catalog_items (trust_tier);
CREATE INDEX catalog_item_versions_artifact_idx ON catalog_item_versions (item_id, snapshot_present, version);

CREATE TYPE instance_state AS ENUM ('pending', 'deploying', 'running', 'upgrading', 'degraded', 'failed', 'deleting');

CREATE TABLE resource_instances (
    id              TEXT PRIMARY KEY,
    uid             UUID NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_id      TEXT NOT NULL,
    catalog_item_id TEXT NOT NULL, -- external/discovered identities need not have catalog rows
    version         TEXT NOT NULL,
    artifact_digest TEXT NOT NULL DEFAULT '',
    owner_team      TEXT NOT NULL DEFAULT '',
    spec            JSONB NOT NULL,
    resource_ref    JSONB NOT NULL DEFAULT '{}',
    health          TEXT NOT NULL DEFAULT 'unknown',
    sync_state      TEXT NOT NULL DEFAULT '',
    status_message  TEXT NOT NULL DEFAULT '',
    state           instance_state NOT NULL DEFAULT 'pending',
    management_mode management_mode NOT NULL DEFAULT 'adopt',
    commit_sha      TEXT NOT NULL DEFAULT '',
    pr_url          TEXT NOT NULL DEFAULT '',
    observed_revision TEXT NOT NULL DEFAULT '',
    sync_operation_id TEXT NOT NULL DEFAULT '',
    sync_operation_phase TEXT NOT NULL DEFAULT '',
    operation_finished_at TIMESTAMPTZ,
    repo_id         TEXT,
    generation      INT NOT NULL DEFAULT 1,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (id, org_id),
    UNIQUE (id, uid, org_id),
    CONSTRAINT resource_instances_cluster_org_fkey FOREIGN KEY (cluster_id, org_id)
        REFERENCES clusters(id, org_id) ON DELETE CASCADE,
    CONSTRAINT resource_instances_repo_org_fkey FOREIGN KEY (repo_id, org_id)
        REFERENCES tenant_git_repos(id, org_id) ON DELETE SET NULL (repo_id)
);

CREATE INDEX resource_instances_org_idx ON resource_instances (org_id, cluster_id);
CREATE INDEX resource_instances_ref_idx ON resource_instances (cluster_id, (resource_ref->>'kind'), (resource_ref->>'name'), (resource_ref->>'namespace'));
CREATE INDEX resource_instances_repo_idx ON resource_instances (repo_id) WHERE repo_id IS NOT NULL;
CREATE UNIQUE INDEX resource_instances_uid_idx ON resource_instances(uid);

CREATE TABLE approval_requests (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    item_id    TEXT REFERENCES catalog_items(id) ON DELETE CASCADE,
    version    TEXT NOT NULL,
    cluster_id TEXT,
    spec       JSONB NOT NULL,
    requester  TEXT NOT NULL,
    approver   TEXT NOT NULL DEFAULT '',
    state      TEXT NOT NULL DEFAULT 'pending',
    reason     TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ,
    cancelled_by TEXT NOT NULL DEFAULT '',
    name       TEXT NOT NULL DEFAULT '',
    namespace  TEXT NOT NULL DEFAULT '',
    owner_team TEXT NOT NULL DEFAULT '',
    channel    TEXT NOT NULL DEFAULT '',
    instance_id TEXT NOT NULL DEFAULT '',
    action     TEXT NOT NULL DEFAULT '',
    artifact_digest TEXT NOT NULL DEFAULT '',
    deployment_plan_id TEXT NOT NULL DEFAULT '',
    repo_id    TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at TIMESTAMPTZ,
    CONSTRAINT approval_requests_cluster_org_fkey FOREIGN KEY (cluster_id, org_id)
        REFERENCES clusters(id, org_id) ON DELETE SET NULL (cluster_id),
    CONSTRAINT approval_requests_repo_org_fkey FOREIGN KEY (repo_id, org_id)
        REFERENCES tenant_git_repos(id, org_id) ON DELETE SET NULL (repo_id)
);

CREATE INDEX approval_requests_org_idx ON approval_requests (org_id, state);

CREATE TABLE cloud_accounts (
    id               TEXT PRIMARY KEY,
    org_id           TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider         TEXT NOT NULL DEFAULT 'aws',
    account_id       TEXT NOT NULL,
    role_arn         TEXT NOT NULL,
    external_id      TEXT NOT NULL DEFAULT '',
    issuer_url       TEXT NOT NULL DEFAULT '',
    run_context      TEXT NOT NULL DEFAULT 'tenant',
    state            TEXT NOT NULL DEFAULT 'pending_validation',
    validated_at     TIMESTAMPTZ,
    validation_error TEXT NOT NULL DEFAULT '',
    created_by       TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, provider, account_id),
    UNIQUE (id, org_id)
);

CREATE TABLE tenant_zones (
    id                    TEXT PRIMARY KEY,
    slug                  TEXT NOT NULL UNIQUE,
    display_name          TEXT NOT NULL,
    owner_org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    org_id                TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    ou_id                 TEXT NOT NULL,
    region                TEXT NOT NULL,
    tier                  TEXT NOT NULL DEFAULT 'starter',
    state                 TEXT NOT NULL DEFAULT 'requested',
    management_account_id TEXT NOT NULL,
    aws_account_id        TEXT NOT NULL DEFAULT '',
    cluster_id            TEXT,
    cloud_account_id      TEXT,
    keycloak_org_id       TEXT NOT NULL DEFAULT '',
    git_repo              TEXT NOT NULL DEFAULT '',
    tags                  JSONB NOT NULL DEFAULT '{}',
    error                 TEXT NOT NULL DEFAULT '',
    created_by            TEXT NOT NULL DEFAULT '',
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT tenant_zones_management_account_org_fkey FOREIGN KEY (management_account_id, owner_org_id)
        REFERENCES cloud_accounts(id, org_id),
    CONSTRAINT tenant_zones_cloud_account_org_fkey FOREIGN KEY (cloud_account_id, org_id)
        REFERENCES cloud_accounts(id, org_id),
    CONSTRAINT tenant_zones_cluster_org_fkey FOREIGN KEY (cluster_id, org_id)
        REFERENCES clusters(id, org_id)
);

CREATE TABLE tenant_zone_steps (
    zone_id      TEXT NOT NULL REFERENCES tenant_zones(id) ON DELETE CASCADE,
    step         TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending',
    external_ref TEXT NOT NULL DEFAULT '',
    detail       JSONB NOT NULL DEFAULT '{}',
    attempts     INT NOT NULL DEFAULT 0,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (zone_id, step)
);

CREATE INDEX tenant_zones_state_idx ON tenant_zones (state);
CREATE INDEX tenant_zones_owner_org_idx ON tenant_zones (owner_org_id);

CREATE TABLE policies (
    id         TEXT PRIMARY KEY,
    org_id     TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    target     TEXT NOT NULL,
    engine     TEXT NOT NULL DEFAULT 'rego',
    source     TEXT NOT NULL,
    enabled    BOOLEAN NOT NULL DEFAULT true,
    version    INT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX policies_org_name_key ON policies (COALESCE(org_id, ''), name);
CREATE INDEX policies_org_idx ON policies (org_id);

CREATE TABLE cluster_sets (
    id             TEXT PRIMARY KEY,
    org_id         TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    label_selector JSONB NOT NULL DEFAULT '{}',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, name),
    UNIQUE (id, org_id)
);

CREATE INDEX cluster_sets_org_idx ON cluster_sets (org_id);

CREATE TABLE policy_packs (
    id         TEXT PRIMARY KEY,
    org_id     TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    engine     TEXT NOT NULL,
    oci_ref    TEXT NOT NULL DEFAULT '',
    version    TEXT NOT NULL,
    parameters JSONB NOT NULL DEFAULT '{}',
    manifests  JSONB NOT NULL DEFAULT '[]',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Policy assignment targets and global policy/pack references are deliberately
-- polymorphic; application validation enforces supported target ownership.
CREATE TABLE policy_assignments (
    id          TEXT PRIMARY KEY,
    pack_id     TEXT NOT NULL REFERENCES policy_packs(id) ON DELETE CASCADE,
    target_type TEXT NOT NULL,
    target_id   TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'active',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (pack_id, target_type, target_id)
);

CREATE INDEX policy_assignments_pack_idx ON policy_assignments (pack_id);

CREATE TABLE exemptions (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    policy_id   TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    scope       JSONB NOT NULL DEFAULT '{}',
    reason      TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'pending',
    expires_at  TIMESTAMPTZ NOT NULL,
    approved_by TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX exemptions_lookup_idx ON exemptions (org_id, policy_id, state, expires_at);

CREATE TABLE notification_endpoints (
    id         TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    kind       TEXT NOT NULL,
    url        TEXT NOT NULL,
    secret_enc BYTEA,
    secret_dek_enc BYTEA,
    events     TEXT[] NOT NULL DEFAULT '{}',
    enabled    BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, name),
    UNIQUE (id, org_id),
    CONSTRAINT notification_endpoints_secret_pair CHECK (
        (secret_enc IS NULL AND secret_dek_enc IS NULL)
        OR (secret_enc IS NOT NULL AND secret_dek_enc IS NOT NULL)
    )
);

CREATE INDEX notification_endpoints_org_idx ON notification_endpoints (org_id);

CREATE TABLE notification_deliveries (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id  TEXT NOT NULL,
    org_id       TEXT NOT NULL,
    event_type   TEXT NOT NULL,
    payload      JSONB NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending',
    attempts     INT NOT NULL DEFAULT 0,
    last_error   TEXT NOT NULL DEFAULT '',
    outbox_event_id BIGINT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at TIMESTAMPTZ,
    CONSTRAINT notification_deliveries_endpoint_org_fkey FOREIGN KEY (endpoint_id, org_id)
        REFERENCES notification_endpoints(id, org_id) ON DELETE CASCADE,
    CONSTRAINT notification_deliveries_outbox_org_fkey FOREIGN KEY (outbox_event_id, org_id)
        REFERENCES outbox(id, org_id) ON DELETE SET NULL (outbox_event_id)
);

CREATE INDEX notification_deliveries_status_idx ON notification_deliveries (status, created_at);
CREATE INDEX notification_deliveries_retention_idx ON notification_deliveries (created_at, id);
CREATE UNIQUE INDEX notification_deliveries_outbox_idx
    ON notification_deliveries(endpoint_id, outbox_event_id) WHERE outbox_event_id IS NOT NULL;

CREATE TABLE cluster_addons (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    scope           TEXT NOT NULL DEFAULT 'cluster' CHECK (scope IN ('fleet','cluster')),
    cluster_id      TEXT,
    catalog_item    TEXT NOT NULL,
    state           TEXT NOT NULL DEFAULT 'discovered'
                    CHECK (state IN ('discovered', 'adopting', 'managed', 'update_failed')),
    deploy_mode     TEXT NOT NULL DEFAULT 'application'
                    CHECK (deploy_mode IN ('application', 'applicationset')),
    repo_id         TEXT,
    repo_path       TEXT NOT NULL DEFAULT '',
    source          JSONB NOT NULL,
    chart_version   TEXT NOT NULL DEFAULT '',
    values          JSONB NOT NULL DEFAULT '{}',
    argocd_app      TEXT NOT NULL DEFAULT '',
    health          TEXT NOT NULL DEFAULT '',
    sync            TEXT NOT NULL DEFAULT '',
    discovered_meta JSONB,
    commit_sha      TEXT NOT NULL DEFAULT '',
    pr_url          TEXT NOT NULL DEFAULT '',
    prune_enabled   BOOLEAN NOT NULL DEFAULT FALSE,
    namespace       TEXT NOT NULL DEFAULT '',
    cluster_selector JSONB,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT cluster_addons_cluster_org_fkey FOREIGN KEY (cluster_id, org_id)
        REFERENCES clusters(id, org_id) ON DELETE CASCADE,
    CONSTRAINT cluster_addons_repo_org_fkey FOREIGN KEY (repo_id, org_id)
        REFERENCES tenant_git_repos(id, org_id) ON DELETE SET NULL (repo_id),
    CONSTRAINT cluster_addons_scope_shape CHECK (
        (scope = 'fleet' AND cluster_id IS NULL AND deploy_mode = 'applicationset')
        OR (scope = 'cluster' AND cluster_id IS NOT NULL AND deploy_mode = 'application'))
);

CREATE UNIQUE INDEX cluster_addons_fleet_item_key
    ON cluster_addons (org_id, catalog_item) WHERE scope = 'fleet';
CREATE UNIQUE INDEX cluster_addons_cluster_item_key
    ON cluster_addons (org_id, cluster_id, catalog_item) WHERE scope = 'cluster';
CREATE INDEX cluster_addons_org_idx ON cluster_addons (org_id);
CREATE INDEX cluster_addons_repo_idx ON cluster_addons (repo_id) WHERE repo_id IS NOT NULL;

CREATE TABLE extensions (
    id         TEXT PRIMARY KEY,
    org_id     TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    version    TEXT NOT NULL,
    kind       TEXT NOT NULL DEFAULT 'backend',
    manifest   JSONB NOT NULL DEFAULT '{}',
    endpoint   TEXT NOT NULL DEFAULT '',
    checksum   TEXT NOT NULL DEFAULT '',
    state      TEXT NOT NULL DEFAULT 'pending',
    ui         JSONB,
    client_id  TEXT NOT NULL DEFAULT '',
    contracts  JSONB,
    degraded_reason TEXT NOT NULL DEFAULT '',
    degraded_detail TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (name),
    CONSTRAINT extensions_degraded_reason_check CHECK (degraded_reason IN (
        '', 'contract_unsupported', 'handshake_failed', 'identity_mismatch',
        'checksum_mismatch', 'process_exited'))
);

CREATE INDEX extensions_org_idx ON extensions (org_id);
CREATE INDEX extensions_client_id_idx ON extensions (client_id) WHERE client_id <> '';

CREATE TABLE rollouts (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    kind            TEXT NOT NULL,
    target_ref      TEXT NOT NULL DEFAULT '',
    desired_version TEXT NOT NULL DEFAULT '',
    stages          JSONB NOT NULL DEFAULT '[]',
    state           TEXT NOT NULL DEFAULT 'pending',
    current_stage   INT NOT NULL DEFAULT 0,
    gate_context    JSONB,
    created_by      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, name),
    UNIQUE (id, org_id)
);

CREATE INDEX rollouts_org_idx ON rollouts (org_id);

CREATE TABLE rollout_targets (
    rollout_id       TEXT NOT NULL,
    org_id           TEXT NOT NULL,
    cluster_id       TEXT NOT NULL,
    stage            INT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'pending',
    command_id       TEXT,
    observed_health  TEXT NOT NULL DEFAULT '',
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (rollout_id, cluster_id, stage),
    CONSTRAINT rollout_targets_rollout_org_fkey FOREIGN KEY (rollout_id, org_id)
        REFERENCES rollouts(id, org_id) ON DELETE CASCADE,
    CONSTRAINT rollout_targets_cluster_org_fkey FOREIGN KEY (cluster_id, org_id)
        REFERENCES clusters(id, org_id) ON DELETE CASCADE
);

CREATE INDEX rollout_targets_rollout_idx ON rollout_targets (rollout_id, stage);

CREATE TABLE agent_channels (
    id                    TEXT PRIMARY KEY,
    org_id                TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_set_id        TEXT NOT NULL,
    channel               TEXT NOT NULL,
    desired_agent_version TEXT NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (cluster_set_id, channel),
    CONSTRAINT agent_channels_cluster_set_org_fkey FOREIGN KEY (cluster_set_id, org_id)
        REFERENCES cluster_sets(id, org_id) ON DELETE CASCADE
);

CREATE INDEX agent_channels_set_idx ON agent_channels (cluster_set_id);

CREATE TABLE drift_events (
    id            TEXT PRIMARY KEY,
    org_id        TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_id    TEXT NOT NULL,
    kind          TEXT NOT NULL,
    resource_ref  TEXT NOT NULL DEFAULT '',
    desired_hash  TEXT NOT NULL DEFAULT '',
    reported_hash TEXT NOT NULL DEFAULT '',
    detail        TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'open',
    detected_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT drift_events_cluster_org_fkey FOREIGN KEY (cluster_id, org_id)
        REFERENCES clusters(id, org_id) ON DELETE CASCADE
);

CREATE INDEX drift_events_org_idx ON drift_events (org_id, status, detected_at);

CREATE TABLE approval_config (
    org_id     TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    config     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE secret_stores (
    id         TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    scope      TEXT NOT NULL CHECK (scope IN ('platform','cluster')),
    targets    JSONB NOT NULL,
    provider   JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, name)
);

CREATE TABLE identity_clients (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    client_id     TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    type          TEXT NOT NULL CHECK (type IN ('service', 'public')),
    audiences     JSONB NOT NULL DEFAULT '[]',
    scopes        JSONB NOT NULL DEFAULT '[]',
    redirect_uris JSONB NOT NULL DEFAULT '[]',
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, name)
);

CREATE TABLE idp_brokers (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        TEXT NOT NULL UNIQUE REFERENCES organizations(id) ON DELETE CASCADE,
    alias         TEXT NOT NULL,
    issuer_url    TEXT NOT NULL,
    client_id     TEXT NOT NULL,
    claim_mapping JSONB NOT NULL DEFAULT '{}',
    domain_hints  JSONB NOT NULL DEFAULT '[]',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, alias)
);

CREATE TABLE platform_resources (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('keycloak-realm', 'keycloak-client', 'dns-zone', 'tenant-namespace')),
    name        TEXT NOT NULL,
    desired     JSONB NOT NULL DEFAULT '{}',
    status      TEXT NOT NULL DEFAULT 'reconciling' CHECK (status IN ('ready', 'reconciling', 'failed')),
    detail      TEXT NOT NULL DEFAULT '',
    reported_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, kind, name)
);

CREATE INDEX platform_resources_org_idx ON platform_resources (org_id);

CREATE TABLE scaffold_runs (
    id               TEXT PRIMARY KEY,
    org_id           TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    template_item_id TEXT NOT NULL REFERENCES catalog_items(id),
    template_version TEXT NOT NULL,
    display_name     TEXT NOT NULL,
    values           JSONB NOT NULL DEFAULT '{}',
    phase            TEXT NOT NULL DEFAULT 'pending',
    error            TEXT NOT NULL DEFAULT '',
    outputs          JSONB NOT NULL DEFAULT '{}',
    idempotency_key  TEXT,
    template_digest  TEXT NOT NULL DEFAULT '',
    created_by       TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    cancelled_at     TIMESTAMPTZ,
    UNIQUE (id, org_id)
);

CREATE UNIQUE INDEX scaffold_runs_idempotency_idx
    ON scaffold_runs (org_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX scaffold_runs_org_idx ON scaffold_runs (org_id);
CREATE INDEX scaffold_runs_phase_idx ON scaffold_runs (phase);

CREATE TABLE scaffold_run_steps (
    run_id       TEXT NOT NULL REFERENCES scaffold_runs(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    state        TEXT NOT NULL DEFAULT 'pending',
    attempts     INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    error        TEXT NOT NULL DEFAULT '',
    result       JSONB NOT NULL DEFAULT '{}',
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, name)
);

CREATE TABLE tenant_deletions (
    org_id       TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    state        TEXT NOT NULL DEFAULT 'awaiting_approval'
                 CHECK (state IN ('awaiting_approval','deleting','delete_failed')),
    step         TEXT NOT NULL DEFAULT '',
    force        BOOLEAN NOT NULL DEFAULT false,
    reason       TEXT NOT NULL DEFAULT '',
    requested_by TEXT NOT NULL,
    approval_id  TEXT NOT NULL DEFAULT '',
    snapshot     JSONB NOT NULL DEFAULT '{}',
    last_error   TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Archived audit deliberately survives organization deletion and is governed
-- by operator-owned retention rather than a tenant foreign key.
CREATE TABLE audit_archive (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        TEXT NOT NULL,
    actor         TEXT NOT NULL,
    actor_class   TEXT NOT NULL DEFAULT 'unknown' CHECK (actor_class IN ('human','machine','unknown')),
    impersonator  TEXT,
    action        TEXT NOT NULL,
    object_type   TEXT NOT NULL,
    object_id     TEXT NOT NULL,
    payload       JSONB,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    archived_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX audit_archive_id_idx ON audit_archive (id);
CREATE INDEX audit_archive_org_retention_idx ON audit_archive (org_id, archived_at, id);
CREATE INDEX audit_archive_retention_idx ON audit_archive (archived_at, id);

CREATE TABLE user_git_connections (
    id                TEXT PRIMARY KEY,
    org_id            TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_sub          TEXT NOT NULL,
    provider          TEXT NOT NULL,
    provider_login    TEXT NOT NULL,
    scopes            TEXT NOT NULL DEFAULT '',
    refresh_token_enc BYTEA NOT NULL,
    dek_enc           BYTEA NOT NULL,
    api_base          TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at      TIMESTAMPTZ,
    UNIQUE (org_id, user_sub, provider)
);

CREATE TABLE user_extension_sessions (
    id                TEXT PRIMARY KEY,
    org_id            TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_sub          TEXT NOT NULL,
    extension         TEXT NOT NULL,
    cluster_id        TEXT NOT NULL,
    session_token_enc BYTEA NOT NULL,
    dek_enc           BYTEA NOT NULL,
    expires_at        TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- cluster_id is an extension/provider scope key, not necessarily a
    -- clusters row; extension registration and invocation own validation.
    UNIQUE (org_id, user_sub, extension, cluster_id)
);

CREATE TABLE agent_command_credentials (
    credential_ref TEXT PRIMARY KEY,
    command_id     TEXT NOT NULL,
    cluster_id     TEXT NOT NULL,
    token_enc      BYTEA NOT NULL,
    dek_enc        BYTEA NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    redeemed_at    TIMESTAMPTZ,
    CONSTRAINT agent_command_credentials_command_cluster_fkey FOREIGN KEY (command_id, cluster_id)
        REFERENCES agent_commands(id, cluster_id) ON DELETE CASCADE
);

CREATE INDEX agent_command_credentials_expiry_idx
    ON agent_command_credentials (expires_at) WHERE redeemed_at IS NULL;

CREATE TABLE cluster_tunnel_heartbeats (
    cluster_id          TEXT PRIMARY KEY REFERENCES clusters(id) ON DELETE CASCADE,
    kubeproxy_instance  TEXT NOT NULL DEFAULT '',
    connected_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Feature-flag scope_key is intentionally polymorphic (platform or cluster) and
-- is validated by the feature-flag service rather than a conditional SQL FK.
CREATE TABLE feature_flags (
    flag_key   TEXT NOT NULL,
    scope      TEXT NOT NULL CHECK (scope IN ('platform', 'cluster')),
    scope_key  TEXT NOT NULL DEFAULT '',
    value      JSONB NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (flag_key, scope, scope_key)
);

CREATE TABLE leader_leases (
    name        TEXT PRIMARY KEY,
    holder      TEXT NOT NULL,
    acquired_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);

CREATE TABLE trusted_source_states (
    kind                  TEXT NOT NULL CHECK (kind IN ('catalog', 'template')),
    source_id             TEXT NOT NULL,
    fingerprint           TEXT NOT NULL,
    state                 TEXT NOT NULL CHECK (state IN ('never-synced', 'ready', 'stale', 'failed', 'policy-changed', 'unconfigured')),
    generation            BIGINT NOT NULL DEFAULT 0,
    item_count            INTEGER NOT NULL DEFAULT 0,
    last_attempt_at       TIMESTAMPTZ,
    last_success_at       TIMESTAMPTZ,
    last_good_index_ref   TEXT NOT NULL DEFAULT '',
    last_good_index_digest TEXT NOT NULL DEFAULT '',
    last_error_code       TEXT NOT NULL DEFAULT '',
    last_error            TEXT NOT NULL DEFAULT '',
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, source_id)
);

CREATE INDEX trusted_source_states_success_idx ON trusted_source_states (kind, source_id, last_success_at);

CREATE TABLE resource_targets (
    id            TEXT PRIMARY KEY,
    org_id        TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    resource_kind TEXT NOT NULL CHECK (resource_kind = 'cluster'),
    resource_id   TEXT NOT NULL,
    capability    TEXT NOT NULL,
    config        JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(config) = 'object'),
    enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    is_default    BOOLEAN NOT NULL DEFAULT FALSE,
    revision      BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by    TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, capability, resource_kind, resource_id),
    UNIQUE (org_id, capability, name),
    UNIQUE (id, org_id),
    CONSTRAINT resource_targets_cluster_org_fkey FOREIGN KEY (resource_id, org_id)
        REFERENCES clusters(id, org_id) ON DELETE CASCADE
);

CREATE INDEX resource_targets_org_idx ON resource_targets (org_id);
CREATE INDEX resource_targets_resource_idx ON resource_targets (resource_kind, resource_id);
CREATE UNIQUE INDEX resource_targets_one_default
    ON resource_targets (org_id, capability) WHERE is_default;

CREATE TABLE resource_target_grants (
    target_id  TEXT NOT NULL,
    org_id     TEXT NOT NULL,
    team_id    UUID NOT NULL,
    relation   TEXT NOT NULL CHECK (relation IN ('view', 'use', 'provision')),
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (target_id, team_id),
    CONSTRAINT resource_target_grants_target_org_fkey FOREIGN KEY (target_id, org_id)
        REFERENCES resource_targets(id, org_id) ON DELETE CASCADE,
    CONSTRAINT resource_target_grants_team_org_fkey FOREIGN KEY (team_id, org_id)
        REFERENCES teams(id, org_id) ON DELETE CASCADE
);

CREATE INDEX resource_target_grants_team_idx ON resource_target_grants (team_id);

-- W2 resource-oriented IAM desired state is additive. Legacy role, membership,
-- grant, and visibility objects above remain untouched until their consumers
-- are rewritten by the approved downstream cleanup.
CREATE TABLE organization_members (
    org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    removed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE team_memberships (
    org_id  TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id UUID NOT NULL,
    user_id TEXT NOT NULL,
    PRIMARY KEY (org_id, team_id, user_id),
    CONSTRAINT team_memberships_team_org_fkey FOREIGN KEY (team_id, org_id)
        REFERENCES teams(id, org_id) ON DELETE CASCADE,
    CONSTRAINT team_memberships_member_org_fkey FOREIGN KEY (org_id, user_id)
        REFERENCES organization_members(org_id, user_id) ON DELETE CASCADE
);

CREATE TABLE iam_policies (
    id                        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id                    TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                      TEXT NOT NULL,
    display_name              TEXT NOT NULL DEFAULT '',
    description               TEXT NOT NULL DEFAULT '',
    origin                    TEXT NOT NULL CHECK (origin IN ('default','custom')),
    default_definition_version BIGINT,
    active_version            BIGINT NOT NULL DEFAULT 1 CHECK (active_version > 0),
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at                TIMESTAMPTZ,
    UNIQUE (org_id, id),
    UNIQUE (org_id, name),
    CONSTRAINT iam_policies_origin_metadata CHECK (
        (origin = 'default' AND default_definition_version IS NOT NULL AND default_definition_version > 0)
        OR (origin = 'custom' AND default_definition_version IS NULL)
    )
);

CREATE TABLE iam_policy_versions (
    org_id             TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    policy_id          UUID NOT NULL,
    version            BIGINT NOT NULL CHECK (version > 0),
    document           JSONB NOT NULL CHECK (jsonb_typeof(document) = 'object'),
    raw_document       TEXT,
    raw_format         TEXT NOT NULL DEFAULT '' CHECK (raw_format IN ('','json','yaml')),
    content_hash       TEXT NOT NULL CHECK (content_hash ~ '^sha256:[0-9a-f]{64}$'),
    resolution_hash    TEXT NOT NULL DEFAULT '',
    source_generations JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(source_generations) = 'object'),
    actor              TEXT NOT NULL DEFAULT '',
    source             TEXT NOT NULL DEFAULT '',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, policy_id, version),
    CONSTRAINT iam_policy_versions_document_org_fkey FOREIGN KEY (policy_id, org_id)
        REFERENCES iam_policies(id, org_id) ON DELETE CASCADE
);

ALTER TABLE iam_policies ADD CONSTRAINT iam_policies_active_version_fkey
    FOREIGN KEY (org_id, id, active_version)
    REFERENCES iam_policy_versions(org_id, policy_id, version)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE iam_roles (
    id                        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id                    TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                      TEXT NOT NULL,
    display_name              TEXT NOT NULL DEFAULT '',
    description               TEXT NOT NULL DEFAULT '',
    origin                    TEXT NOT NULL CHECK (origin IN ('default','custom')),
    default_definition_version BIGINT,
    active_version            BIGINT NOT NULL DEFAULT 1 CHECK (active_version > 0),
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at                TIMESTAMPTZ,
    UNIQUE (org_id, id),
    UNIQUE (org_id, name),
    CONSTRAINT iam_roles_origin_metadata CHECK (
        (origin = 'default' AND default_definition_version IS NOT NULL AND default_definition_version > 0)
        OR (origin = 'custom' AND default_definition_version IS NULL)
    )
);

CREATE TABLE iam_role_versions (
    org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    role_id      UUID NOT NULL,
    version      BIGINT NOT NULL CHECK (version > 0),
    document     JSONB NOT NULL CHECK (jsonb_typeof(document) = 'object'),
    raw_document TEXT,
    raw_format   TEXT NOT NULL DEFAULT '' CHECK (raw_format IN ('','json','yaml')),
    content_hash TEXT NOT NULL CHECK (content_hash ~ '^sha256:[0-9a-f]{64}$'),
    actor        TEXT NOT NULL DEFAULT '',
    source       TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, role_id, version),
    CONSTRAINT iam_role_versions_document_org_fkey FOREIGN KEY (role_id, org_id)
        REFERENCES iam_roles(id, org_id) ON DELETE CASCADE
);

ALTER TABLE iam_roles ADD CONSTRAINT iam_roles_active_version_fkey
    FOREIGN KEY (org_id, id, active_version)
    REFERENCES iam_role_versions(org_id, role_id, version)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE iam_role_version_policy_refs (
    org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    role_id      UUID NOT NULL,
    role_version BIGINT NOT NULL,
    policy_id    UUID NOT NULL,
    PRIMARY KEY (org_id, role_id, role_version, policy_id),
    CONSTRAINT iam_role_version_policy_refs_version_fkey FOREIGN KEY (org_id, role_id, role_version)
        REFERENCES iam_role_versions(org_id, role_id, version) ON DELETE CASCADE,
    CONSTRAINT iam_role_version_policy_refs_policy_org_fkey FOREIGN KEY (policy_id, org_id)
        REFERENCES iam_policies(id, org_id) ON DELETE CASCADE
);

CREATE TABLE iam_role_bindings (
    id                        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id                    TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                      TEXT NOT NULL,
    display_name              TEXT NOT NULL DEFAULT '',
    description               TEXT NOT NULL DEFAULT '',
    origin                    TEXT NOT NULL CHECK (origin IN ('default','custom')),
    default_definition_version BIGINT,
    active_version            BIGINT NOT NULL DEFAULT 1 CHECK (active_version > 0),
    active                    BOOLEAN NOT NULL DEFAULT true,
    deactivated_at            TIMESTAMPTZ,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at                TIMESTAMPTZ,
    UNIQUE (org_id, id),
    UNIQUE (org_id, name),
    CONSTRAINT iam_role_bindings_origin_metadata CHECK (
        (origin = 'default' AND default_definition_version IS NOT NULL AND default_definition_version > 0)
        OR (origin = 'custom' AND default_definition_version IS NULL)
    ),
    CONSTRAINT iam_role_bindings_active_state CHECK (
        (active AND deactivated_at IS NULL) OR (NOT active AND deactivated_at IS NOT NULL)
    )
);

CREATE TABLE iam_role_binding_versions (
    org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    binding_id   UUID NOT NULL,
    version      BIGINT NOT NULL CHECK (version > 0),
    role_id      UUID NOT NULL,
    document     JSONB NOT NULL CHECK (jsonb_typeof(document) = 'object'),
    raw_document TEXT,
    raw_format   TEXT NOT NULL DEFAULT '' CHECK (raw_format IN ('','json','yaml')),
    content_hash TEXT NOT NULL CHECK (content_hash ~ '^sha256:[0-9a-f]{64}$'),
    actor        TEXT NOT NULL DEFAULT '',
    source       TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, binding_id, version),
    CONSTRAINT iam_role_binding_versions_binding_org_fkey FOREIGN KEY (binding_id, org_id)
        REFERENCES iam_role_bindings(id, org_id) ON DELETE CASCADE,
    CONSTRAINT iam_role_binding_versions_role_org_fkey FOREIGN KEY (role_id, org_id)
        REFERENCES iam_roles(id, org_id)
);

ALTER TABLE iam_role_bindings ADD CONSTRAINT iam_role_bindings_active_version_fkey
    FOREIGN KEY (org_id, id, active_version)
    REFERENCES iam_role_binding_versions(org_id, binding_id, version)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE iam_role_binding_version_teams (
    org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    binding_id      UUID NOT NULL,
    binding_version BIGINT NOT NULL,
    team_id         UUID NOT NULL,
    PRIMARY KEY (org_id, binding_id, binding_version, team_id),
    CONSTRAINT iam_role_binding_version_teams_version_fkey FOREIGN KEY (org_id, binding_id, binding_version)
        REFERENCES iam_role_binding_versions(org_id, binding_id, version) ON DELETE CASCADE,
    CONSTRAINT iam_role_binding_version_teams_team_org_fkey FOREIGN KEY (team_id, org_id)
        REFERENCES teams(id, org_id)
);

CREATE TABLE iam_role_binding_version_users (
    org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    binding_id      UUID NOT NULL,
    binding_version BIGINT NOT NULL,
    user_id         TEXT NOT NULL,
    PRIMARY KEY (org_id, binding_id, binding_version, user_id),
    CONSTRAINT iam_role_binding_version_users_version_fkey FOREIGN KEY (org_id, binding_id, binding_version)
        REFERENCES iam_role_binding_versions(org_id, binding_id, version) ON DELETE CASCADE,
    CONSTRAINT iam_role_binding_version_users_member_org_fkey FOREIGN KEY (org_id, user_id)
        REFERENCES organization_members(org_id, user_id)
);

CREATE TABLE iam_resource_policies (
    id                        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id                    TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                      TEXT NOT NULL,
    display_name              TEXT NOT NULL DEFAULT '',
    description               TEXT NOT NULL DEFAULT '',
    ownership                 TEXT NOT NULL CHECK (ownership IN ('organization','platform')),
    origin                    TEXT NOT NULL CHECK (origin IN ('default','custom')),
    default_definition_version BIGINT,
    active_version            BIGINT NOT NULL DEFAULT 1 CHECK (active_version > 0),
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at                TIMESTAMPTZ,
    UNIQUE (org_id, id),
    UNIQUE (org_id, name),
    CONSTRAINT iam_resource_policies_origin_metadata CHECK (
        (origin = 'default' AND ownership = 'organization' AND default_definition_version IS NOT NULL AND default_definition_version > 0)
        OR (origin = 'custom' AND default_definition_version IS NULL)
    )
);

CREATE TABLE iam_resource_policy_versions (
    org_id              TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    resource_policy_id  UUID NOT NULL,
    version             BIGINT NOT NULL CHECK (version > 0),
    document            JSONB NOT NULL CHECK (jsonb_typeof(document) = 'object'),
    raw_document        TEXT,
    raw_format          TEXT NOT NULL DEFAULT '' CHECK (raw_format IN ('','json','yaml')),
    content_hash        TEXT NOT NULL CHECK (content_hash ~ '^sha256:[0-9a-f]{64}$'),
    resolution_hash     TEXT NOT NULL DEFAULT '',
    source_generations  JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(source_generations) = 'object'),
    actor               TEXT NOT NULL DEFAULT '',
    source              TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, resource_policy_id, version),
    CONSTRAINT iam_resource_policy_versions_document_org_fkey FOREIGN KEY (resource_policy_id, org_id)
        REFERENCES iam_resource_policies(id, org_id) ON DELETE CASCADE
);

ALTER TABLE iam_resource_policies ADD CONSTRAINT iam_resource_policies_active_version_fkey
    FOREIGN KEY (org_id, id, active_version)
    REFERENCES iam_resource_policy_versions(org_id, resource_policy_id, version)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE iam_resource_policy_version_clusters (
    org_id                   TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    resource_policy_id       UUID NOT NULL,
    resource_policy_version  BIGINT NOT NULL,
    cluster_id               TEXT NOT NULL,
    PRIMARY KEY (org_id, resource_policy_id, resource_policy_version, cluster_id),
    CONSTRAINT iam_resource_policy_version_clusters_version_fkey
        FOREIGN KEY (org_id, resource_policy_id, resource_policy_version)
        REFERENCES iam_resource_policy_versions(org_id, resource_policy_id, version) ON DELETE CASCADE,
    CONSTRAINT iam_resource_policy_version_clusters_cluster_org_fkey FOREIGN KEY (cluster_id, org_id)
        REFERENCES clusters(id, org_id) ON DELETE CASCADE
);

CREATE TABLE iam_policy_sets (
    org_id     TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    revision   BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE iam_projection_status (
    org_id                    TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    desired_policy_revision   BIGINT NOT NULL DEFAULT 0 CHECK (desired_policy_revision >= 0),
    applied_policy_revision   BIGINT NOT NULL DEFAULT 0 CHECK (applied_policy_revision >= 0),
    desired_document_hash     TEXT NOT NULL DEFAULT '',
    applied_document_hash     TEXT NOT NULL DEFAULT '',
    desired_selector_hash     TEXT NOT NULL DEFAULT '',
    applied_selector_hash     TEXT NOT NULL DEFAULT '',
    desired_publication_hash  TEXT NOT NULL DEFAULT '',
    applied_publication_hash  TEXT NOT NULL DEFAULT '',
    state                     TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','reconciling','converged','failed')),
    retry_count               BIGINT NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
    last_attempt_at           TIMESTAMPTZ,
    last_success_at           TIMESTAMPTZ,
    last_error                TEXT NOT NULL DEFAULT '',
    lock_owner                TEXT NOT NULL DEFAULT '',
    lock_token                UUID,
    lock_acquired_at          TIMESTAMPTZ,
    lock_expires_at           TIMESTAMPTZ,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT iam_projection_status_revision_order CHECK (applied_policy_revision <= desired_policy_revision),
    CONSTRAINT iam_projection_status_lock_fields CHECK (
        (lock_token IS NULL AND lock_owner = '' AND lock_acquired_at IS NULL AND lock_expires_at IS NULL)
        OR (lock_token IS NOT NULL AND lock_owner <> '' AND lock_acquired_at IS NOT NULL AND lock_expires_at IS NOT NULL)
    )
);

CREATE TABLE cluster_access_grants (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_id     TEXT NOT NULL,
    team_id        UUID NOT NULL,
    profile        TEXT NOT NULL CHECK (profile IN ('admin','operator','editor','viewer')),
    state          TEXT NOT NULL DEFAULT 'proposed' CHECK (state IN ('proposed','confirmed','deactivated')),
    revision       BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    proposed_by    TEXT NOT NULL DEFAULT '',
    confirmed_by   TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    confirmed_at   TIMESTAMPTZ,
    deactivated_at TIMESTAMPTZ,
    UNIQUE (org_id, id),
    UNIQUE (org_id, cluster_id, team_id),
    CONSTRAINT cluster_access_grants_cluster_org_fkey FOREIGN KEY (cluster_id, org_id)
        REFERENCES clusters(id, org_id) ON DELETE CASCADE,
    CONSTRAINT cluster_access_grants_team_org_fkey FOREIGN KEY (team_id, org_id)
        REFERENCES teams(id, org_id) ON DELETE CASCADE,
    CONSTRAINT cluster_access_grants_state_fields CHECK (
        (state = 'proposed' AND confirmed_by IS NULL AND confirmed_at IS NULL AND deactivated_at IS NULL)
        OR (state = 'confirmed' AND confirmed_by IS NOT NULL AND confirmed_at IS NOT NULL AND deactivated_at IS NULL)
        OR (state = 'deactivated' AND deactivated_at IS NOT NULL)
    )
);

-- +goose StatementBegin
CREATE FUNCTION reject_active_iam_organization_deletion() RETURNS trigger AS $$
BEGIN
    IF OLD.status NOT IN ('deleting','deleted') AND EXISTS (
        SELECT 1 FROM iam_policy_sets WHERE org_id = OLD.id
    ) THEN
        RAISE EXCEPTION 'active organization % has IAM desired state', OLD.id;
    END IF;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION reject_iam_version_mutation() RETURNS trigger AS $$
BEGIN
    -- Cascading organization deletion removes the parent before child triggers
    -- run. The parent trigger above rejects active deletion; a missing parent
    -- here is therefore the approved cascade, as is an explicitly deleting row.
    IF TG_OP = 'DELETE' AND NOT EXISTS (
        SELECT 1 FROM organizations WHERE id = OLD.org_id AND status NOT IN ('deleting','deleted')
    ) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION '% is immutable', TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION protect_iam_default_document() RETURNS trigger AS $$
BEGIN
    IF OLD.origin = 'default' AND EXISTS (
        SELECT 1 FROM organizations WHERE id = OLD.org_id AND status = 'active'
    ) THEN
        RAISE EXCEPTION '% default documents are deletion-protected', TG_TABLE_NAME;
    END IF;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER organizations_reject_active_iam_deletion BEFORE DELETE ON organizations
    FOR EACH ROW EXECUTE FUNCTION reject_active_iam_organization_deletion();
CREATE TRIGGER iam_policies_protect_default BEFORE DELETE ON iam_policies
    FOR EACH ROW EXECUTE FUNCTION protect_iam_default_document();
CREATE TRIGGER iam_policy_versions_immutable BEFORE UPDATE OR DELETE ON iam_policy_versions
    FOR EACH ROW EXECUTE FUNCTION reject_iam_version_mutation();
CREATE TRIGGER iam_roles_protect_default BEFORE DELETE ON iam_roles
    FOR EACH ROW EXECUTE FUNCTION protect_iam_default_document();
CREATE TRIGGER iam_role_versions_immutable BEFORE UPDATE OR DELETE ON iam_role_versions
    FOR EACH ROW EXECUTE FUNCTION reject_iam_version_mutation();
CREATE TRIGGER iam_role_version_policy_refs_immutable BEFORE UPDATE OR DELETE ON iam_role_version_policy_refs
    FOR EACH ROW EXECUTE FUNCTION reject_iam_version_mutation();
CREATE TRIGGER iam_role_bindings_protect_default BEFORE DELETE ON iam_role_bindings
    FOR EACH ROW EXECUTE FUNCTION protect_iam_default_document();
CREATE TRIGGER iam_role_binding_versions_immutable BEFORE UPDATE OR DELETE ON iam_role_binding_versions
    FOR EACH ROW EXECUTE FUNCTION reject_iam_version_mutation();
CREATE TRIGGER iam_role_binding_version_teams_immutable BEFORE UPDATE OR DELETE ON iam_role_binding_version_teams
    FOR EACH ROW EXECUTE FUNCTION reject_iam_version_mutation();
CREATE TRIGGER iam_role_binding_version_users_immutable BEFORE UPDATE OR DELETE ON iam_role_binding_version_users
    FOR EACH ROW EXECUTE FUNCTION reject_iam_version_mutation();
CREATE TRIGGER iam_resource_policies_protect_default BEFORE DELETE ON iam_resource_policies
    FOR EACH ROW EXECUTE FUNCTION protect_iam_default_document();
CREATE TRIGGER iam_resource_policy_versions_immutable BEFORE UPDATE OR DELETE ON iam_resource_policy_versions
    FOR EACH ROW EXECUTE FUNCTION reject_iam_version_mutation();
CREATE TRIGGER iam_resource_policy_version_clusters_immutable BEFORE UPDATE OR DELETE ON iam_resource_policy_version_clusters
    FOR EACH ROW EXECUTE FUNCTION reject_iam_version_mutation();

CREATE TABLE deployment_plans (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    requester TEXT NOT NULL,
    idempotency_key TEXT NOT NULL DEFAULT '',
    operation TEXT NOT NULL CHECK (operation IN ('deploy', 'provisionExisting')),
    source_kind TEXT NOT NULL CHECK (source_kind IN ('catalog', 'chart', 'template')),
    app_instance_id TEXT,
    scaffold_run_id TEXT,
    app_cluster_id TEXT,
    app_version TEXT NOT NULL,
    app_ref TEXT NOT NULL DEFAULT '',
    app_digest TEXT NOT NULL,
    pack_item_id TEXT NOT NULL DEFAULT '',
    pack_version TEXT NOT NULL DEFAULT '',
    pack_digest TEXT NOT NULL DEFAULT '',
    pack_render_contract TEXT NOT NULL DEFAULT '',
    capability_digest TEXT NOT NULL DEFAULT '',
    plan_fingerprint TEXT NOT NULL,
    state TEXT NOT NULL,
    gate_state JSONB NOT NULL DEFAULT '{}',
    plan_document JSONB NOT NULL,
    approval_id TEXT NOT NULL DEFAULT '',
    error_code TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, requester, idempotency_key),
    UNIQUE (id, org_id),
    CONSTRAINT deployment_plans_instance_org_fkey FOREIGN KEY (app_instance_id, org_id)
        REFERENCES resource_instances(id, org_id) ON DELETE SET NULL (app_instance_id),
    CONSTRAINT deployment_plans_scaffold_org_fkey FOREIGN KEY (scaffold_run_id, org_id)
        REFERENCES scaffold_runs(id, org_id) ON DELETE SET NULL (scaffold_run_id),
    CONSTRAINT deployment_plans_cluster_org_fkey FOREIGN KEY (app_cluster_id, org_id)
        REFERENCES clusters(id, org_id) ON DELETE SET NULL (app_cluster_id)
);

CREATE INDEX deployment_plans_org_state_idx ON deployment_plans (org_id, state);
CREATE INDEX deployment_plans_app_instance_idx ON deployment_plans (app_instance_id, updated_at DESC);
CREATE INDEX deployment_plans_scaffold_run_idx ON deployment_plans (scaffold_run_id);

CREATE TABLE observability_companions (
    id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL UNIQUE,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    app_instance_id TEXT,
    scaffold_run_id TEXT,
    companion_instance_id TEXT,
    target_id TEXT,
    target_revision BIGINT NOT NULL,
    target_cluster_id TEXT NOT NULL,
    target_selection JSONB NOT NULL,
    app_source_digest TEXT NOT NULL,
    app_revision TEXT NOT NULL,
    pack_item_id TEXT NOT NULL,
    pack_version TEXT NOT NULL,
    pack_digest TEXT NOT NULL,
    pack_render_contract TEXT NOT NULL,
    capability_digest TEXT NOT NULL,
    render_intent JSONB NOT NULL DEFAULT '{}',
    state TEXT NOT NULL CHECK (state IN ('blocked_external_gate', 'waiting_for_app', 'approval_pending', 'render_pending', 'deploying', 'verification_pending', 'ready', 'verification_failed', 'unavailable', 'cancelled')),
    generation BIGINT NOT NULL CHECK (generation > 0),
    latest_verification_id TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    companion_document JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (id, generation),
    CONSTRAINT observability_companions_plan_org_fkey FOREIGN KEY (plan_id, org_id)
        REFERENCES deployment_plans(id, org_id) ON DELETE CASCADE,
    CONSTRAINT observability_companions_app_org_fkey FOREIGN KEY (app_instance_id, org_id)
        REFERENCES resource_instances(id, org_id) ON DELETE SET NULL (app_instance_id),
    CONSTRAINT observability_companions_scaffold_org_fkey FOREIGN KEY (scaffold_run_id, org_id)
        REFERENCES scaffold_runs(id, org_id) ON DELETE SET NULL (scaffold_run_id),
    CONSTRAINT observability_companions_instance_org_fkey FOREIGN KEY (companion_instance_id, org_id)
        REFERENCES resource_instances(id, org_id) ON DELETE SET NULL (companion_instance_id),
    CONSTRAINT observability_companions_target_org_fkey FOREIGN KEY (target_id, org_id)
        REFERENCES resource_targets(id, org_id) ON DELETE SET NULL (target_id),
    CONSTRAINT observability_companions_cluster_org_fkey FOREIGN KEY (target_cluster_id, org_id)
        REFERENCES clusters(id, org_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX observability_companions_active_target_idx
    ON observability_companions (org_id, app_instance_id, target_id)
    WHERE app_instance_id IS NOT NULL AND target_id IS NOT NULL
      AND state NOT IN ('verification_failed', 'cancelled', 'blocked_external_gate');
CREATE INDEX observability_companions_app_idx ON observability_companions (app_instance_id, updated_at DESC);
CREATE INDEX observability_companions_state_idx ON observability_companions (org_id, state);

CREATE TABLE observability_verification_results (
    companion_id TEXT NOT NULL,
    generation BIGINT NOT NULL,
    run_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    suite_digest TEXT NOT NULL,
    suite_profile TEXT NOT NULL,
    target_revision BIGINT NOT NULL,
    app_revision TEXT NOT NULL,
    pack_digest TEXT NOT NULL,
    capability_digest TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('passed', 'failed')),
    checks JSONB NOT NULL,
    result_document JSONB NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (companion_id, generation, run_id, attempt, suite_digest),
    FOREIGN KEY (companion_id, generation) REFERENCES observability_companions(id, generation) ON DELETE CASCADE
);

CREATE INDEX observability_verification_current_idx
    ON observability_verification_results (companion_id, generation, received_at DESC);
CREATE INDEX observability_verification_retention_idx
    ON observability_verification_results (expires_at, received_at);

CREATE TABLE verification_suite_releases (
    id                  TEXT PRIMARY KEY,
    org_id              TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    source_id           TEXT NOT NULL,
    suite_digest        TEXT NOT NULL,
    descriptor          JSONB NOT NULL,
    normalized_suite    JSONB NOT NULL,
    workflow_template   BYTEA NOT NULL,
    content_digest      TEXT NOT NULL,
    evidence_digest     TEXT NOT NULL DEFAULT '',
    source_fingerprint  TEXT NOT NULL,
    eligibility         TEXT NOT NULL,
    trust_tier          TEXT NOT NULL,
    unsigned            BOOLEAN NOT NULL DEFAULT FALSE,
    admitted_at         TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(org_id, suite_digest),
    UNIQUE(id, org_id, suite_digest)
);

CREATE INDEX verification_suite_releases_org_idx ON verification_suite_releases(org_id, id);

CREATE TABLE verification_environment_policies (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    target_id       TEXT NOT NULL,
    target_revision BIGINT NOT NULL,
    environment     TEXT NOT NULL CHECK (environment IN ('development','staging','production')),
    policy_revision BIGINT NOT NULL CHECK (policy_revision > 0),
    limits          JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(org_id, target_id),
    UNIQUE(id, org_id),
    CONSTRAINT verification_environment_target_org_fkey FOREIGN KEY (target_id, org_id)
        REFERENCES resource_targets(id, org_id) ON DELETE CASCADE
);

CREATE INDEX verification_environment_policies_org_idx ON verification_environment_policies(org_id);

CREATE TABLE verification_suite_grants (
    id                      TEXT PRIMARY KEY,
    org_id                  TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    environment_policy_id   TEXT NOT NULL,
    suite_release_id        TEXT NOT NULL,
    suite_digest            TEXT NOT NULL,
    profile                 TEXT NOT NULL,
    grant_revision          BIGINT NOT NULL CHECK (grant_revision > 0),
    grant_spec              JSONB NOT NULL,
    expires_at              TIMESTAMPTZ,
    revoked_at              TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(environment_policy_id, suite_digest, profile),
    UNIQUE(id, org_id, suite_digest),
    CONSTRAINT verification_suite_grants_environment_org_fkey FOREIGN KEY (environment_policy_id, org_id)
        REFERENCES verification_environment_policies(id, org_id) ON DELETE CASCADE,
    CONSTRAINT verification_suite_grants_release_org_digest_fkey FOREIGN KEY (suite_release_id, org_id, suite_digest)
        REFERENCES verification_suite_releases(id, org_id, suite_digest) ON DELETE RESTRICT
);

CREATE INDEX verification_suite_grants_lookup_idx
    ON verification_suite_grants(org_id, suite_digest, profile) WHERE revoked_at IS NULL;

CREATE TABLE verification_policies (
    id                  TEXT PRIMARY KEY,
    org_id              TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    instance_id         TEXT NOT NULL,
    instance_uid        UUID NOT NULL,
    policy_revision     BIGINT NOT NULL CHECK (policy_revision > 0),
    enabled             BOOLEAN NOT NULL,
    current             BOOLEAN NOT NULL DEFAULT TRUE,
    app_artifact_digest TEXT NOT NULL,
    suite_grant_id      TEXT NOT NULL,
    suite_digest        TEXT NOT NULL,
    profile             TEXT NOT NULL,
    policy_spec         JSONB NOT NULL,
    render_fingerprint  TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(instance_id, policy_revision),
    CONSTRAINT verification_policies_instance_org_uid_fkey FOREIGN KEY (instance_id, instance_uid, org_id)
        REFERENCES resource_instances(id, uid, org_id) ON DELETE CASCADE,
    CONSTRAINT verification_policies_grant_org_digest_fkey FOREIGN KEY (suite_grant_id, org_id, suite_digest)
        REFERENCES verification_suite_grants(id, org_id, suite_digest)
);

CREATE UNIQUE INDEX verification_policies_current_idx ON verification_policies(instance_id) WHERE current;
CREATE INDEX verification_policies_org_idx ON verification_policies(org_id, instance_id);

CREATE TABLE verification_runs (
    id                  TEXT PRIMARY KEY,
    run_key             TEXT NOT NULL UNIQUE,
    org_id              TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    instance_id         TEXT NOT NULL,
    instance_uid        UUID NOT NULL,
    app_revision        TEXT NOT NULL,
    app_artifact_digest TEXT NOT NULL,
    suite_digest        TEXT NOT NULL,
    profile             TEXT NOT NULL,
    trigger             JSONB NOT NULL,
    trigger_fingerprint TEXT NOT NULL,
    status              TEXT NOT NULL,
    disposition         TEXT NOT NULL DEFAULT '',
    reason_code         TEXT NOT NULL DEFAULT '',
    message             TEXT NOT NULL DEFAULT '',
    policy_revision     BIGINT NOT NULL,
    grant_revision      BIGINT NOT NULL,
    latest_attempt      INT NOT NULL DEFAULT 1,
    outcome             JSONB,
    outcome_digest      TEXT NOT NULL DEFAULT '',
    expires_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(id, org_id),
    CONSTRAINT verification_runs_instance_org_uid_fkey FOREIGN KEY (instance_id, instance_uid, org_id)
        REFERENCES resource_instances(id, uid, org_id) ON DELETE CASCADE
);

CREATE INDEX verification_runs_history_idx ON verification_runs(org_id, instance_id, created_at DESC);
CREATE INDEX verification_runs_scheduler_idx ON verification_runs(status, updated_at);
CREATE INDEX verification_runs_gate_idx
    ON verification_runs(instance_uid, app_artifact_digest, suite_digest, profile, status, expires_at);
CREATE INDEX verification_runs_retention_idx ON verification_runs(updated_at, id);

CREATE TABLE verification_run_attempts (
    run_id             TEXT NOT NULL,
    org_id             TEXT NOT NULL,
    attempt            INT NOT NULL,
    workflow_name      TEXT NOT NULL DEFAULT '',
    workflow_namespace TEXT NOT NULL DEFAULT '',
    workflow_uid       TEXT NOT NULL DEFAULT '',
    cluster_id         TEXT,
    render_fingerprint TEXT NOT NULL DEFAULT '',
    outcome_digest     TEXT NOT NULL DEFAULT '',
    outcome            JSONB,
    state              TEXT NOT NULL DEFAULT 'verification_pending',
    message            TEXT NOT NULL DEFAULT '',
    started_at         TIMESTAMPTZ,
    finished_at        TIMESTAMPTZ,
    observed_at        TIMESTAMPTZ,
    expires_at         TIMESTAMPTZ,
    links_expire_at    TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(run_id, attempt),
    CONSTRAINT verification_run_attempts_run_org_fkey FOREIGN KEY (run_id, org_id)
        REFERENCES verification_runs(id, org_id) ON DELETE CASCADE,
    CONSTRAINT verification_run_attempts_cluster_org_fkey FOREIGN KEY (cluster_id, org_id)
        REFERENCES clusters(id, org_id) ON DELETE SET NULL (cluster_id)
);

CREATE UNIQUE INDEX verification_run_attempts_workflow_idx
    ON verification_run_attempts(cluster_id, workflow_uid) WHERE workflow_uid <> '';
CREATE INDEX verification_run_attempts_retention_idx
    ON verification_run_attempts(expires_at, created_at);

CREATE TABLE verification_report_receipts (
    cluster_id      TEXT NOT NULL,
    org_id          TEXT NOT NULL,
    workflow_uid    TEXT NOT NULL,
    resource_version TEXT NOT NULL,
    run_id          TEXT NOT NULL,
    attempt         INT NOT NULL,
    payload_digest  TEXT NOT NULL,
    received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(cluster_id, workflow_uid, resource_version),
    CONSTRAINT verification_report_receipts_run_org_fkey FOREIGN KEY (run_id, org_id)
        REFERENCES verification_runs(id, org_id) ON DELETE CASCADE,
    CONSTRAINT verification_report_receipts_cluster_org_fkey FOREIGN KEY (cluster_id, org_id)
        REFERENCES clusters(id, org_id) ON DELETE CASCADE
);

CREATE INDEX verification_report_receipts_run_idx ON verification_report_receipts(run_id, attempt);
CREATE INDEX verification_report_receipts_retention_idx ON verification_report_receipts(received_at, run_id);

CREATE TABLE verification_promotion_policies (
    id                  TEXT PRIMARY KEY,
    org_id              TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    target_instance_id  TEXT NOT NULL,
    source_instance_id  TEXT NOT NULL,
    required_suite_digest TEXT NOT NULL,
    required_profile    TEXT NOT NULL,
    policy_revision     BIGINT NOT NULL CHECK (policy_revision > 0),
    policy_spec         JSONB NOT NULL,
    current             BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(target_instance_id, policy_revision),
    CONSTRAINT verification_promotion_target_org_fkey FOREIGN KEY (target_instance_id, org_id)
        REFERENCES resource_instances(id, org_id) ON DELETE CASCADE,
    CONSTRAINT verification_promotion_source_org_fkey FOREIGN KEY (source_instance_id, org_id)
        REFERENCES resource_instances(id, org_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX verification_promotion_policies_current_idx
    ON verification_promotion_policies(target_instance_id) WHERE current;

-- M2 product analytics uses event-time canonical facts. Actor subjects are
-- internal-only and never exposed through this schema to telemetry or APIs.
CREATE TABLE adoption_event_receipts (
    org_id           TEXT NOT NULL,
    actor_subject    TEXT NOT NULL,
    event_id         UUID NOT NULL,
    contract_version TEXT NOT NULL CHECK (contract_version = 'v1'),
    request_hash     TEXT NOT NULL,
    fact_key         TEXT NOT NULL UNIQUE,
    received_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, actor_subject, event_id)
);

CREATE INDEX adoption_event_receipts_retention_idx ON adoption_event_receipts (received_at, event_id);

CREATE TABLE adoption_activity_facts (
    fact_key          TEXT PRIMARY KEY,
    org_id            TEXT NOT NULL,
    actor_subject     TEXT,
    kind              TEXT NOT NULL CHECK (kind IN ('user_activity','login','managed_operation')),
    feature           TEXT CHECK (feature IS NULL OR feature IN ('deployments','approvals','fleet_rollouts')),
    cluster_id        TEXT,
    occurred_at       TIMESTAMPTZ NOT NULL,
    received_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    source            TEXT NOT NULL,
    source_reference  TEXT NOT NULL,
    attribution_source TEXT NOT NULL CHECK (attribution_source IN (
        'audit_event_time_ownership','outbox_workflow_ownership',
        'authenticated_resource_ownership','current_platform_state')),
    rule_version      TEXT NOT NULL,
    CONSTRAINT adoption_activity_actor CHECK (
        (kind IN ('user_activity','login') AND actor_subject IS NOT NULL AND actor_subject <> '')
        OR kind = 'managed_operation'
    )
);

CREATE INDEX adoption_activity_facts_ingest_idx ON adoption_activity_facts (occurred_at, fact_key);
CREATE INDEX adoption_activity_facts_org_idx ON adoption_activity_facts (org_id, occurred_at, fact_key);
CREATE INDEX adoption_activity_facts_retention_idx ON adoption_activity_facts (occurred_at, fact_key);
CREATE INDEX adoption_activity_facts_cluster_idx ON adoption_activity_facts (org_id, cluster_id, occurred_at)
    WHERE cluster_id IS NOT NULL;

CREATE TABLE adoption_activity_buckets (
    bucket_key    TEXT PRIMARY KEY,
    bucket_start  TIMESTAMPTZ NOT NULL,
    org_id        TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('user_activity','login','managed_operation')),
    actor_subject TEXT NOT NULL DEFAULT '',
    feature       TEXT NOT NULL DEFAULT '',
    cluster_id    TEXT NOT NULL DEFAULT '',
    fact_count    BIGINT NOT NULL CHECK (fact_count > 0),
    last_generation BIGINT NOT NULL DEFAULT 0 CHECK (last_generation >= 0),
    UNIQUE (bucket_start, org_id, kind, actor_subject, feature, cluster_id)
);

CREATE INDEX adoption_activity_buckets_expiry_idx ON adoption_activity_buckets (bucket_start, bucket_key);
CREATE INDEX adoption_activity_buckets_org_idx ON adoption_activity_buckets (org_id, bucket_start, bucket_key);
CREATE INDEX adoption_activity_buckets_generation_idx ON adoption_activity_buckets (last_generation, bucket_start, bucket_key);
CREATE INDEX adoption_activity_buckets_kind_idx ON adoption_activity_buckets (kind, bucket_start, org_id, bucket_key);

CREATE TABLE adoption_window_members (
    scope        TEXT NOT NULL CHECK (scope IN ('organization','instance')),
    org_id       TEXT NOT NULL DEFAULT '',
    window_key   TEXT NOT NULL CHECK (window_key IN ('24h','7d','30d')),
    subject_type TEXT NOT NULL CHECK (subject_type IN ('user','cluster')),
    subject_key  TEXT NOT NULL,
    feature      TEXT NOT NULL DEFAULT '',
    bucket_count BIGINT NOT NULL CHECK (bucket_count >= 0),
    PRIMARY KEY (scope, org_id, window_key, subject_type, subject_key, feature),
    CONSTRAINT adoption_window_scope_org CHECK (
        (scope = 'organization' AND org_id <> '') OR (scope = 'instance' AND org_id = '')
    )
);

CREATE TABLE adoption_window_bucket_presence (
    window_key   TEXT NOT NULL CHECK (window_key IN ('24h','7d','30d')),
    bucket_key   TEXT NOT NULL REFERENCES adoption_activity_buckets(bucket_key) ON DELETE CASCADE,
    bucket_start TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (window_key,bucket_key)
);

CREATE INDEX adoption_window_bucket_presence_expiry_idx ON adoption_window_bucket_presence (window_key,bucket_start,bucket_key);

CREATE TABLE adoption_window_state (
    window_key          TEXT PRIMARY KEY CHECK (window_key IN ('24h','7d','30d')),
    last_as_of          TIMESTAMPTZ,
    last_fact_generation BIGINT NOT NULL DEFAULT 0 CHECK (last_fact_generation >= 0),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO adoption_window_state (window_key) VALUES ('24h'),('7d'),('30d');

CREATE TABLE adoption_repair_windows (
    scope           TEXT NOT NULL CHECK (scope IN ('organization','instance')),
    org_id          TEXT NOT NULL DEFAULT '',
    window_key      TEXT NOT NULL CHECK (window_key IN ('24h','7d','30d')),
    bucket_start    TIMESTAMPTZ NOT NULL,
    fact_generation BIGINT NOT NULL CHECK (fact_generation > 0),
    rule_version    TEXT NOT NULL,
    PRIMARY KEY (scope,org_id,window_key,bucket_start,rule_version),
    CONSTRAINT adoption_repair_scope_org CHECK (
        (scope = 'organization' AND org_id <> '') OR (scope = 'instance' AND org_id = '')
    )
);

CREATE INDEX adoption_repair_windows_generation_idx ON adoption_repair_windows (fact_generation,window_key,scope,org_id);

CREATE TABLE adoption_coverage_gaps (
    gap_key     TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    reason      TEXT NOT NULL CHECK (reason IN ('actor_class_unknown','activity_recording_failed')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX adoption_coverage_gaps_window_idx ON adoption_coverage_gaps (org_id,occurred_at,gap_key);
CREATE INDEX adoption_coverage_gaps_retention_idx ON adoption_coverage_gaps (occurred_at,gap_key);

CREATE TABLE adoption_rolling_aggregates (
    scope                    TEXT NOT NULL CHECK (scope IN ('organization','instance')),
    org_id                   TEXT NOT NULL DEFAULT '',
    window_key               TEXT NOT NULL CHECK (window_key IN ('24h','7d','30d')),
    as_of                    TIMESTAMPTZ NOT NULL,
    rule_version             TEXT NOT NULL,
    active_users             BIGINT NOT NULL CHECK (active_users >= 0),
    logins                   BIGINT NOT NULL CHECK (logins >= 0),
    active_organizations     BIGINT NOT NULL CHECK (active_organizations >= 0),
    actively_managed_clusters BIGINT NOT NULL CHECK (actively_managed_clusters >= 0),
    complete                  BOOLEAN NOT NULL DEFAULT FALSE,
    coverage_start            TIMESTAMPTZ,
    PRIMARY KEY (scope, org_id, window_key, as_of, rule_version),
    CONSTRAINT adoption_rolling_scope_org CHECK (
        (scope = 'organization' AND org_id <> '') OR (scope = 'instance' AND org_id = '')
    )
);

CREATE INDEX adoption_rolling_aggregates_retention_idx ON adoption_rolling_aggregates (as_of, org_id);

CREATE TABLE adoption_feature_rolling (
    scope                   TEXT NOT NULL CHECK (scope IN ('organization','instance')),
    org_id                  TEXT NOT NULL DEFAULT '',
    window_key              TEXT NOT NULL CHECK (window_key IN ('24h','7d','30d')),
    feature                 TEXT NOT NULL CHECK (feature IN ('deployments','approvals','fleet_rollouts')),
    as_of                   TIMESTAMPTZ NOT NULL,
    rule_version            TEXT NOT NULL,
    eligible_organizations  BIGINT NOT NULL CHECK (eligible_organizations >= 0),
    configured_organizations BIGINT NOT NULL CHECK (configured_organizations >= 0),
    using_organizations     BIGINT NOT NULL CHECK (using_organizations >= 0),
    complete                BOOLEAN NOT NULL DEFAULT FALSE,
    coverage_start          TIMESTAMPTZ,
    PRIMARY KEY (scope, org_id, window_key, feature, as_of, rule_version),
    CONSTRAINT adoption_feature_scope_org CHECK (
        (scope = 'organization' AND org_id <> '') OR (scope = 'instance' AND org_id = '')
    )
);

CREATE INDEX adoption_feature_rolling_retention_idx ON adoption_feature_rolling (as_of, org_id);

CREATE TABLE adoption_org_daily (
    day                      DATE NOT NULL,
    org_id                   TEXT NOT NULL,
    rule_version             TEXT NOT NULL,
    as_of                    TIMESTAMPTZ,
    active_users             BIGINT NOT NULL CHECK (active_users >= 0),
    logins                   BIGINT NOT NULL CHECK (logins >= 0),
    active_organization      BOOLEAN NOT NULL,
    actively_managed_clusters BIGINT NOT NULL CHECK (actively_managed_clusters >= 0),
    PRIMARY KEY (org_id, day, rule_version)
);

CREATE INDEX adoption_org_daily_retention_idx ON adoption_org_daily (day, org_id);

CREATE TABLE adoption_feature_daily (
    day                      DATE NOT NULL,
    scope                    TEXT NOT NULL CHECK (scope IN ('organization','instance')),
    org_id                   TEXT NOT NULL DEFAULT '',
    feature                  TEXT NOT NULL CHECK (feature IN ('deployments','approvals','fleet_rollouts')),
    rule_version             TEXT NOT NULL,
    as_of                    TIMESTAMPTZ,
    eligible_organizations   BIGINT NOT NULL CHECK (eligible_organizations >= 0),
    configured_organizations BIGINT NOT NULL CHECK (configured_organizations >= 0),
    using_organizations      BIGINT NOT NULL CHECK (using_organizations >= 0),
    PRIMARY KEY (scope, org_id, feature, day, rule_version),
    CONSTRAINT adoption_feature_daily_scope_org CHECK (
        (scope = 'organization' AND org_id <> '') OR (scope = 'instance' AND org_id = '')
    )
);

CREATE INDEX adoption_feature_daily_retention_idx ON adoption_feature_daily (day, org_id);

CREATE TABLE adoption_ingest_cursors (
    source_name  TEXT PRIMARY KEY CHECK (source_name IN (
        'audit_hot','audit_archive','outbox','server_activity',
        'audit_hot_reconcile','audit_archive_reconcile','outbox_reconcile')),
    cursor_time  TIMESTAMPTZ,
    cursor_id    TEXT NOT NULL DEFAULT '',
    rule_version TEXT NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE adoption_refresh_state (
    id                    SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    last_attempt_at       TIMESTAMPTZ,
    last_success_at       TIMESTAMPTZ,
    source_watermark      TIMESTAMPTZ,
    coverage_start        TIMESTAMPTZ,
    detail_retention_floor TIMESTAMPTZ,
    rule_version          TEXT NOT NULL DEFAULT 'adoption-rules-v1',
    last_error_code       TEXT NOT NULL DEFAULT '',
    repair_pending        BOOLEAN NOT NULL DEFAULT FALSE,
    fact_generation       BIGINT NOT NULL DEFAULT 0,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO adoption_refresh_state (id) VALUES (1);

CREATE TABLE rice_proposals (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_scope      TEXT NOT NULL CHECK (owner_scope IN ('organization','instance')),
    org_id           TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    title            TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 160),
    description      TEXT NOT NULL DEFAULT '' CHECK (char_length(description) <= 4000),
    status           TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','finalized')),
    current_revision BIGINT NOT NULL CHECK (current_revision > 0),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT rice_proposal_owner CHECK (
        (owner_scope = 'organization' AND org_id IS NOT NULL)
        OR (owner_scope = 'instance' AND org_id IS NULL)
    )
);

CREATE INDEX rice_proposals_owner_idx ON rice_proposals (owner_scope, org_id, status, id);

CREATE TABLE rice_revisions (
    proposal_id UUID NOT NULL REFERENCES rice_proposals(id) ON DELETE CASCADE,
    revision    BIGINT NOT NULL CHECK (revision > 0),
    title       TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 160),
    description TEXT NOT NULL DEFAULT '' CHECK (char_length(description) <= 4000),
    status      TEXT NOT NULL CHECK (status IN ('draft','finalized')),
    impact      NUMERIC(5,2) CHECK (impact IS NULL OR impact IN (0.25,0.5,1,2,3)),
    confidence  INTEGER CHECK (confidence IS NULL OR confidence BETWEEN 0 AND 100),
    effort      NUMERIC(12,2) CHECK (effort IS NULL OR effort BETWEEN 0.01 AND 1000),
    score       NUMERIC(38,6) CHECK (score IS NULL OR score >= 0),
    change_kind TEXT NOT NULL CHECK (change_kind IN (
        'proposal_created','draft_updated','reach_refreshed','scores_updated','finalized')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (proposal_id, revision)
);

CREATE INDEX rice_revisions_history_idx ON rice_revisions (proposal_id, revision DESC);

CREATE TABLE rice_reach_snapshots (
    proposal_id         UUID NOT NULL,
    revision            BIGINT NOT NULL,
    population          TEXT NOT NULL CHECK (population IN ('active_users','active_organizations','active_clusters')),
    owner_scope         TEXT NOT NULL CHECK (owner_scope IN ('organization','instance')),
    org_id              TEXT,
    window_key          TEXT NOT NULL CHECK (window_key IN ('24h','7d','30d')),
    window_start        TIMESTAMPTZ NOT NULL,
    window_end          TIMESTAMPTZ NOT NULL,
    value               BIGINT NOT NULL CHECK (value >= 0),
    source_query_version TEXT NOT NULL,
    aggregate_as_of     TIMESTAMPTZ NOT NULL,
    evaluated_at        TIMESTAMPTZ NOT NULL,
    rule_version        TEXT NOT NULL,
    PRIMARY KEY (proposal_id, revision),
    CONSTRAINT rice_reach_revision_fkey FOREIGN KEY (proposal_id, revision)
        REFERENCES rice_revisions(proposal_id, revision) ON DELETE CASCADE,
    CONSTRAINT rice_reach_window_order CHECK (window_start < window_end),
    CONSTRAINT rice_reach_owner CHECK (
        (owner_scope = 'organization' AND org_id IS NOT NULL)
        OR (owner_scope = 'instance' AND org_id IS NULL)
    )
);

-- Direct history mutation is forbidden. Foreign-key cascades are allowed only
-- after the parent has disappeared, which ends record lifetime on org deletion.
-- +goose StatementBegin
CREATE FUNCTION reject_rice_mutation() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' AND TG_TABLE_NAME = 'rice_revisions' AND NOT EXISTS (
        SELECT 1 FROM rice_proposals WHERE id = OLD.proposal_id
    ) THEN
        RETURN OLD;
    END IF;
    IF TG_OP = 'DELETE' AND TG_TABLE_NAME = 'rice_reach_snapshots' AND NOT EXISTS (
        SELECT 1 FROM rice_revisions WHERE proposal_id = OLD.proposal_id AND revision = OLD.revision
    ) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION '% is immutable', TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION protect_finalized_rice_proposal() RETURNS trigger AS $$
BEGIN
    IF OLD.status = 'finalized' AND (
        TG_OP = 'UPDATE' OR OLD.org_id IS NULL OR EXISTS (
            SELECT 1 FROM organizations WHERE id = OLD.org_id AND status NOT IN ('deleting','deleted')
        )
    ) THEN
        RAISE EXCEPTION 'finalized RICE proposals are immutable';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER rice_revisions_immutable BEFORE UPDATE OR DELETE ON rice_revisions
    FOR EACH ROW EXECUTE FUNCTION reject_rice_mutation();
CREATE TRIGGER rice_reach_snapshots_immutable BEFORE UPDATE OR DELETE ON rice_reach_snapshots
    FOR EACH ROW EXECUTE FUNCTION reject_rice_mutation();
CREATE TRIGGER rice_proposals_finalized_immutable BEFORE UPDATE OR DELETE ON rice_proposals
    FOR EACH ROW EXECUTE FUNCTION protect_finalized_rice_proposal();

CREATE TABLE audit_ingestions (
    client_id       TEXT NOT NULL,
    event_id        TEXT NOT NULL,
    org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    request_hash    TEXT NOT NULL,
    audit_event_id  UUID NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (client_id, event_id),
    CONSTRAINT audit_ingestions_event_org_fkey FOREIGN KEY (audit_event_id, org_id)
        REFERENCES audit_events(id, org_id) ON DELETE CASCADE
);

CREATE INDEX audit_ingestions_org_idx ON audit_ingestions (org_id, created_at DESC);

-- +goose StatementBegin
CREATE FUNCTION notify_agent_command_change() RETURNS trigger AS $$
BEGIN
    IF (TG_OP = 'INSERT' AND NEW.status = 'pending')
        OR (TG_OP = 'UPDATE' AND NEW.status IN ('acked','nacked') AND OLD.status IS DISTINCT FROM NEW.status) THEN
        PERFORM pg_notify('inari_agent_commands', json_build_object(
            'clusterId', NEW.cluster_id, 'commandId', NEW.id, 'status', NEW.status)::text);
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER agent_commands_notify
AFTER INSERT OR UPDATE OF status ON agent_commands
FOR EACH ROW EXECUTE FUNCTION notify_agent_command_change();

-- +goose StatementBegin
CREATE FUNCTION notify_agent_session_change() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'INSERT' OR OLD.session_id IS DISTINCT FROM NEW.session_id THEN
        PERFORM pg_notify('inari_agent_sessions', json_build_object(
            'clusterId', NEW.cluster_id, 'sessionId', NEW.session_id,
            'ownerInstance', NEW.owner_instance)::text);
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER agent_sessions_notify
AFTER INSERT OR UPDATE OF session_id ON agent_sessions
FOR EACH ROW EXECUTE FUNCTION notify_agent_session_change();

-- +goose StatementBegin
CREATE FUNCTION notify_outbox_insert() RETURNS trigger AS $$
BEGIN
    PERFORM pg_notify('inari_outbox_events', json_build_object(
        'eventId', NEW.id, 'eventType', NEW.event_type)::text);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER outbox_notify
AFTER INSERT ON outbox
FOR EACH ROW EXECUTE FUNCTION notify_outbox_insert();
