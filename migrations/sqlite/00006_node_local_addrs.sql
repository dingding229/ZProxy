-- +goose Up
-- EGRESSIP：持久化 Agent 上报的本机可用出口 IPv4/IPv6 地址列表（JSON 数组）。
ALTER TABLE nodes ADD COLUMN local_addrs_json TEXT NOT NULL DEFAULT '[]';

-- +goose Down
ALTER TABLE nodes DROP COLUMN local_addrs_json;
