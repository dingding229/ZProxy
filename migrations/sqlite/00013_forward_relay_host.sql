-- +goose Up
-- FWDHOP：多跳转发中，上一跳指定连接下一跳节点的具体 IP（空串表示自动推导）。
ALTER TABLE forwards ADD COLUMN relay_target_host TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE forwards DROP COLUMN relay_target_host;
