-- +goose Up
CREATE TABLE user_ports (
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    node_id    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    port       INTEGER NOT NULL,
    PRIMARY KEY (inbound_id, user_id),
    UNIQUE (node_id, port)
);
CREATE INDEX idx_user_ports_node_id ON user_ports(node_id);

INSERT INTO user_ports (inbound_id, node_id, user_id, port)
SELECT sp.inbound_id, i.node_id, sp.user_id, sp.port
  FROM snell_ports sp
  JOIN inbounds i ON i.id = sp.inbound_id;

DROP TABLE snell_ports;

-- +goose Down
CREATE TABLE snell_ports (
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    port       INTEGER NOT NULL,
    PRIMARY KEY (inbound_id, user_id)
);

INSERT INTO snell_ports (inbound_id, user_id, port)
SELECT inbound_id, user_id, port FROM user_ports;

DROP TABLE user_ports;
