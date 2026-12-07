-- +goose Up
CREATE TABLE agent_upgrades (
    id             INTEGER PRIMARY KEY,
    node_id        INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    target_version TEXT    NOT NULL,
    state          TEXT    NOT NULL, -- pending | downloading | switching | succeeded | failed | rolled_back
    message        TEXT    NOT NULL DEFAULT '',
    started_at     INTEGER NOT NULL,
    finished_at    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_agent_upgrades_node ON agent_upgrades(node_id, id DESC);

-- +goose Down
DROP TABLE agent_upgrades;
