-- +goose Up
ALTER TABLE error_logs ADD COLUMN agent_version TEXT NOT NULL DEFAULT '';
ALTER TABLE error_logs ADD COLUMN resolution_reason TEXT NOT NULL DEFAULT '';

ALTER TABLE error_logs ADD COLUMN old_version_since INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE error_logs DROP COLUMN old_version_since;
ALTER TABLE error_logs DROP COLUMN resolution_reason;
ALTER TABLE error_logs DROP COLUMN agent_version;
