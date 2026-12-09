-- +goose Up
ALTER TABLE plans ADD COLUMN max_online_ips INTEGER NOT NULL DEFAULT 0;
ALTER TABLE plans ADD COLUMN online_ip_action TEXT NOT NULL DEFAULT 'alert';
ALTER TABLE users ADD COLUMN max_online_ips INTEGER NULL;
ALTER TABLE users ADD COLUMN online_ip_action TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE users DROP COLUMN online_ip_action;
ALTER TABLE users DROP COLUMN max_online_ips;
ALTER TABLE plans DROP COLUMN online_ip_action;
ALTER TABLE plans DROP COLUMN max_online_ips;
