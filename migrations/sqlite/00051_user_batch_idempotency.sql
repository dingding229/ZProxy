-- +goose Up
CREATE TABLE IF NOT EXISTS user_batch_requests (
    request_id    TEXT PRIMARY KEY,
    fingerprint   TEXT NOT NULL,
    status        TEXT NOT NULL, -- in_progress | completed | unknown
    response_json TEXT NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_batch_requests_expires ON user_batch_requests(expires_at);

-- +goose Down
DROP TABLE IF EXISTS user_batch_requests;
