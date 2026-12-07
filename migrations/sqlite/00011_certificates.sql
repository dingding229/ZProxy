-- +goose Up
CREATE TABLE dns_credentials (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL UNIQUE,
    provider      TEXT    NOT NULL,
    token_enc     TEXT    NOT NULL,
    zone_hint     TEXT    NOT NULL DEFAULT '',
    needs_reentry INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
);

CREATE TABLE acme_accounts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    directory_url TEXT    NOT NULL,
    email         TEXT    NOT NULL,
    key_pem_enc   TEXT    NOT NULL,
    kid           TEXT    NOT NULL DEFAULT '',
    needs_reentry INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    UNIQUE (directory_url, email)
);

CREATE TABLE certificates (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    name               TEXT    NOT NULL UNIQUE,
    domains            TEXT    NOT NULL,
    source             TEXT    NOT NULL,
    cert_pem           TEXT    NOT NULL,
    key_pem_enc        TEXT    NOT NULL,
    not_before         INTEGER NOT NULL DEFAULT 0,
    not_after          INTEGER NOT NULL DEFAULT 0,
    issuer             TEXT    NOT NULL DEFAULT '',
    fingerprint_sha256 TEXT    NOT NULL DEFAULT '',
    acme_account_id    INTEGER REFERENCES acme_accounts(id) ON DELETE SET NULL,
    dns_credential_id  INTEGER REFERENCES dns_credentials(id) ON DELETE SET NULL,
    auto_renew         INTEGER NOT NULL DEFAULT 0,
    last_renew_at      INTEGER NOT NULL DEFAULT 0,
    last_renew_error   TEXT    NOT NULL DEFAULT '',
    next_renew_at      INTEGER NOT NULL DEFAULT 0,
    renew_failures     INTEGER NOT NULL DEFAULT 0,
    needs_reentry      INTEGER NOT NULL DEFAULT 0,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL
);

ALTER TABLE inbounds ADD COLUMN cert_id INTEGER REFERENCES certificates(id);
CREATE INDEX idx_inbounds_cert_id ON inbounds(cert_id);

-- +goose Down
DROP INDEX idx_inbounds_cert_id;
ALTER TABLE inbounds DROP COLUMN cert_id;
DROP TABLE certificates;
DROP TABLE acme_accounts;
DROP TABLE dns_credentials;
