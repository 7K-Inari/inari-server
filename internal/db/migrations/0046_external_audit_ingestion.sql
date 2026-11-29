-- +goose Up
CREATE TABLE audit_ingestions (
    client_id       TEXT NOT NULL,
    event_id        TEXT NOT NULL,
    org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    request_hash    TEXT NOT NULL,
    audit_event_id  UUID NOT NULL REFERENCES audit_events(id) ON DELETE CASCADE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (client_id, event_id)
);
CREATE INDEX audit_ingestions_org_idx ON audit_ingestions (org_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS audit_ingestions;
