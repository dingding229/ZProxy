-- +goose Up
ALTER TABLE forwards ADD COLUMN port_span INTEGER NOT NULL DEFAULT 1;

-- +goose Down
ALTER TABLE forwards DROP COLUMN port_span;
