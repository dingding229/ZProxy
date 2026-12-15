-- +goose Up
CREATE TABLE IF NOT EXISTS user_sub_order (
    user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    item_key TEXT    NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (user_id, item_key)
);
CREATE INDEX IF NOT EXISTS idx_user_sub_order_user_pos ON user_sub_order(user_id, position ASC);

-- +goose Down
DROP TABLE IF EXISTS user_sub_order;
