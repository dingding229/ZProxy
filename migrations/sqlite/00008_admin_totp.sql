-- +goose Up
-- 管理员 TOTP 两步验证与一次性恢复码。

ALTER TABLE admins ADD COLUMN totp_enabled    INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admins ADD COLUMN totp_secret_enc TEXT    NOT NULL DEFAULT '';
ALTER TABLE admins ADD COLUMN totp_last_step  INTEGER NOT NULL DEFAULT -1;

CREATE TABLE admin_recovery_codes (
    id         INTEGER PRIMARY KEY,
    admin_id   INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    code_hash  TEXT    NOT NULL,
    used_at    INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_admin_recovery_codes_admin ON admin_recovery_codes(admin_id);

-- +goose Down
DROP INDEX IF EXISTS idx_admin_recovery_codes_admin;
DROP TABLE IF EXISTS admin_recovery_codes;
ALTER TABLE admins DROP COLUMN totp_last_step;
ALTER TABLE admins DROP COLUMN totp_secret_enc;
ALTER TABLE admins DROP COLUMN totp_enabled;
