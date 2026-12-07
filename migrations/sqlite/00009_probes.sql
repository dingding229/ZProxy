-- +goose Up
CREATE TABLE probe_targets (
    id         INTEGER PRIMARY KEY,
    name       TEXT    NOT NULL,
    kind       TEXT    NOT NULL, -- node | custom
    node_id    INTEGER REFERENCES nodes(id) ON DELETE CASCADE,
    addr       TEXT    NOT NULL, -- host:port
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_probe_targets_node ON probe_targets(node_id);

CREATE TABLE probe_results (
    node_id   INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    target_id INTEGER NOT NULL REFERENCES probe_targets(id) ON DELETE CASCADE,
    ts        INTEGER NOT NULL,
    sent      INTEGER NOT NULL,
    lost      INTEGER NOT NULL,
    min_ms    REAL    NOT NULL DEFAULT 0,
    avg_ms    REAL    NOT NULL DEFAULT 0,
    max_ms    REAL    NOT NULL DEFAULT 0,
    jitter_ms REAL    NOT NULL DEFAULT 0,
    error     TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (node_id, target_id, ts)
);
CREATE INDEX idx_probe_results_ts ON probe_results(ts);
CREATE INDEX idx_probe_results_target_ts ON probe_results(target_id, ts);

-- +goose Down
DROP TABLE probe_results;
DROP TABLE probe_targets;
