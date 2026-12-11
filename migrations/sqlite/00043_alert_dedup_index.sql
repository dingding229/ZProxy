-- +goose Up
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_dedup_status ON alert_deliveries (dedup_key, status);

-- +goose Down
DROP INDEX IF EXISTS idx_alert_deliveries_dedup_status;
