-- +goose Up
ALTER TABLE nodes ADD COLUMN country_code TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE nodes DROP COLUMN country_code;
