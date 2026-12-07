-- +goose Up
-- M7 订阅输出：用户入口开关 sub_entries 与订阅拉取记录 sub_fetches。

ALTER TABLE users ADD COLUMN sub_entries TEXT NOT NULL DEFAULT 'both';

CREATE TABLE sub_fetches (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    fetched_at INTEGER NOT NULL,
    ip         TEXT    NOT NULL DEFAULT '',
    user_agent TEXT    NOT NULL DEFAULT '',
    target     TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX idx_sub_fetches_user ON sub_fetches(user_id, id DESC);

-- +goose Down
DROP INDEX IF EXISTS idx_sub_fetches_user;
DROP TABLE IF EXISTS sub_fetches;
ALTER TABLE users DROP COLUMN sub_entries;
