-- +goose Up
DROP INDEX IF EXISTS idx_sub_short_codes_code;
DROP TABLE IF EXISTS sub_short_codes;

-- +goose Down
CREATE TABLE IF NOT EXISTS sub_short_codes (
    user_id    INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    code       TEXT    NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sub_short_codes_code ON sub_short_codes(code);
