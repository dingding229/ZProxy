-- +goose Up
ALTER TABLE sub_nodes ADD COLUMN name TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE sub_nodes DROP COLUMN name;
