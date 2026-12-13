-- +goose Up
-- IPLC / NAT 端口映射与出口 IP 支持：
-- - nodes.egress_ips：可选的手工配置出口 IP 列表（规范化后的逗号分隔 IPv4/IPv6）
-- - inbounds.public_port：可选对外映射端口（0 表示与监听端口一致）
-- - forwards.public_port：可选对外映射端口（0 表示与监听端口一致）
ALTER TABLE nodes ADD COLUMN egress_ips TEXT NOT NULL DEFAULT '';
ALTER TABLE inbounds ADD COLUMN public_port INTEGER NOT NULL DEFAULT 0;
ALTER TABLE forwards ADD COLUMN public_port INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE forwards DROP COLUMN public_port;
ALTER TABLE inbounds DROP COLUMN public_port;
ALTER TABLE nodes DROP COLUMN egress_ips;
