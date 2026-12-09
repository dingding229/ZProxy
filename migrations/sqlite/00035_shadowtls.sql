-- +goose Up
ALTER TABLE users ADD COLUMN shadowtls_pass TEXT NOT NULL DEFAULT '';
UPDATE users SET shadowtls_pass = lower(hex(randomblob(16))) WHERE shadowtls_pass = '';

-- +goose Down
ALTER TABLE users DROP COLUMN shadowtls_pass;
