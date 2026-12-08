-- +goose Up
ALTER TABLE nodes ADD COLUMN reported_ipv4 TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN reported_ipv6 TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN reported_ip_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN token_enc TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE nodes DROP COLUMN token_enc;
ALTER TABLE nodes DROP COLUMN reported_ip_at;
ALTER TABLE nodes DROP COLUMN reported_ipv6;
ALTER TABLE nodes DROP COLUMN reported_ipv4;
