-- +goose Up
ALTER TABLE agent_upgrades ADD COLUMN task_uid TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_upgrades ADD COLUMN db_instance_id TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_upgrades ADD COLUMN expected_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_upgrades ADD COLUMN generation TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_upgrades ADD COLUMN conflict_note TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_agent_upgrades_task_uid ON agent_upgrades(task_uid) WHERE task_uid != '';

-- +goose Down
DROP INDEX IF EXISTS idx_agent_upgrades_task_uid;
ALTER TABLE agent_upgrades DROP COLUMN conflict_note;
ALTER TABLE agent_upgrades DROP COLUMN generation;
ALTER TABLE agent_upgrades DROP COLUMN expected_sha256;
ALTER TABLE agent_upgrades DROP COLUMN db_instance_id;
ALTER TABLE agent_upgrades DROP COLUMN task_uid;
