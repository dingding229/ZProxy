-- +goose Up
ALTER TABLE user_ext_sources ADD COLUMN removed_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE user_ext_sources ADD COLUMN original_content_enc TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE user_ext_sources DROP COLUMN original_content_enc;
ALTER TABLE user_ext_sources DROP COLUMN removed_json;
