-- +goose Up
-- SEC-01：拆分自动信任本机/容器网桥（trusted_proxies_auto）与 Cloudflare 回源（trusted_proxies_cloudflare）。
-- 新装数据库尚无管理员记录，默认不写入 trusted_proxies_cloudflare（即默认关闭）；
-- 已有安装升级时若原 trusted_proxies_auto 未显式关闭（默认为 true），自动设为 true 保持现有行为。
INSERT OR IGNORE INTO settings (key, value)
SELECT 'trusted_proxies_cloudflare', 'true'
WHERE EXISTS (SELECT 1 FROM admins)
  AND COALESCE((SELECT value FROM settings WHERE key = 'trusted_proxies_auto'), 'true') != 'false';

-- SEC-14：持久化用户门户 TOTP 防重放步长（避免主控重启后 30 秒内验证码可重放）。
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE users DROP COLUMN totp_last_step;
DELETE FROM settings WHERE key = 'trusted_proxies_cloudflare';
