-- +goose Up
-- FWDIP：转发规则出口源 IP 绑定（空串表示由系统默认路由决定）。
ALTER TABLE forwards ADD COLUMN send_through TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE forwards DROP COLUMN send_through;
