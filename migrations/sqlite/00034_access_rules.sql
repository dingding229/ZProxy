-- +goose Up
CREATE TABLE access_rules (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT    NOT NULL DEFAULT '',
    match_type TEXT    NOT NULL CHECK (match_type IN ('domain','domain_suffix','domain_keyword','ip_cidr','port','protocol')),
    pattern    TEXT    NOT NULL,
    action     TEXT    NOT NULL DEFAULT 'block' CHECK (action IN ('block','log')),
    scope_type TEXT    NOT NULL DEFAULT 'global' CHECK (scope_type IN ('global','plan','user')),
    scope_id   INTEGER NOT NULL DEFAULT 0,
    priority   INTEGER NOT NULL DEFAULT 100,
    enabled    INTEGER NOT NULL DEFAULT 1,
    remark     TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX idx_access_rules_priority ON access_rules(priority ASC, id ASC);
CREATE INDEX idx_access_rules_scope ON access_rules(scope_type, scope_id);

-- +goose Down
DROP INDEX IF EXISTS idx_access_rules_scope;
DROP INDEX IF EXISTS idx_access_rules_priority;
DROP TABLE IF EXISTS access_rules;
