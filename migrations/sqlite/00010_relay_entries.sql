-- +goose Up
ALTER TABLE nodes ADD COLUMN relay_address TEXT NOT NULL DEFAULT '';

ALTER TABLE forwards ADD COLUMN kind TEXT NOT NULL DEFAULT 'generic'
    CHECK (kind IN ('generic', 'relay'));

ALTER TABLE forwards ADD COLUMN relay_inbound_id INTEGER REFERENCES inbounds(id) ON DELETE CASCADE
    CHECK ((kind = 'relay' AND relay_inbound_id IS NOT NULL) OR (kind = 'generic' AND relay_inbound_id IS NULL));

CREATE INDEX idx_forwards_relay_inbound ON forwards(relay_inbound_id);

-- +goose Down
DROP INDEX idx_forwards_relay_inbound;
ALTER TABLE forwards DROP COLUMN relay_inbound_id;
ALTER TABLE forwards DROP COLUMN kind;
ALTER TABLE nodes DROP COLUMN relay_address;
