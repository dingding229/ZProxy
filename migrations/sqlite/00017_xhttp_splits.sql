-- +goose Up
CREATE TABLE inbound_xhttp_splits (
    inbound_id           INTEGER PRIMARY KEY REFERENCES inbounds(id) ON DELETE CASCADE,
    download_inbound_id  INTEGER NOT NULL REFERENCES inbounds(id),
    cdn_host             TEXT    NOT NULL,
    cdn_port             INTEGER NOT NULL DEFAULT 443,
    download_host        TEXT    NOT NULL DEFAULT '',
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL
);

CREATE INDEX idx_inbound_xhttp_splits_download ON inbound_xhttp_splits(download_inbound_id);

-- +goose Down
DROP INDEX IF EXISTS idx_inbound_xhttp_splits_download;
DROP TABLE IF EXISTS inbound_xhttp_splits;
