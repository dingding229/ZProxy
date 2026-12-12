-- +goose Up
ALTER TABLE node_traffic_daily ADD COLUMN unapportioned INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE node_traffic_daily DROP COLUMN unapportioned;
