-- +goose Up
ALTER TABLE inbounds ADD COLUMN name TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE inbounds DROP COLUMN name;
