-- +goose Up
ALTER TABLE forwards ADD COLUMN relay_forward_id INTEGER NULL REFERENCES forwards(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS idx_forwards_relay_forward_id ON forwards(relay_forward_id);

-- +goose Down
DROP INDEX IF EXISTS idx_forwards_relay_forward_id;
ALTER TABLE forwards DROP COLUMN relay_forward_id;
