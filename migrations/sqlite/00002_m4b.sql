-- +goose Up
ALTER TABLE users ADD COLUMN last_active_at INTEGER NOT NULL DEFAULT 0;
CREATE INDEX idx_sessions_admin_id ON sessions(admin_id);

-- +goose Down
DROP INDEX idx_sessions_admin_id;
ALTER TABLE users DROP COLUMN last_active_at;
