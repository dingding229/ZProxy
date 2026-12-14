-- +goose Up
ALTER TABLE error_logs ADD COLUMN master_version TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE error_logs DROP COLUMN master_version;
