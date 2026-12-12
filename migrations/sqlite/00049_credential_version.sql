-- +goose Up
-- M02：为管理员与用户门户账号增加凭据版本，用于登录校验与签发挑战/会话之间的原子一致性检查。
ALTER TABLE admins ADD COLUMN credential_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE users ADD COLUMN credential_version INTEGER NOT NULL DEFAULT 1;

-- +goose Down
ALTER TABLE users DROP COLUMN credential_version;
ALTER TABLE admins DROP COLUMN credential_version;
