-- +goose Up
UPDATE inbounds
SET
  protocol = 'vless',
  settings_json = json_object(
    'flow', COALESCE(json_extract(settings_json, '$.flow'), ''),
    'decryption', 'none',
    'udp', CASE WHEN json_extract(settings_json, '$.udp') THEN json('true') ELSE json('false') END,
    'transport', json_object('type', 'tcp'),
    'security', json_object(
      'type', 'reality',
      'reality', json_object(
        'dest', COALESCE(json_extract(settings_json, '$.dest'), ''),
        'server_names', json(COALESCE(json_extract(settings_json, '$.server_names'), '[]')),
        'private_key', COALESCE(json_extract(settings_json, '$.private_key'), ''),
        'short_ids', json(COALESCE(json_extract(settings_json, '$.short_ids'), '[]'))
      )
    )
  )
WHERE protocol = 'vless_reality';

-- +goose Down
UPDATE inbounds
SET
  protocol = 'vless_reality',
  settings_json = json_object(
    'flow', COALESCE(json_extract(settings_json, '$.flow'), ''),
    'dest', COALESCE(json_extract(settings_json, '$.security.reality.dest'), ''),
    'server_names', json(COALESCE(json_extract(settings_json, '$.security.reality.server_names'), '[]')),
    'private_key', COALESCE(json_extract(settings_json, '$.security.reality.private_key'), ''),
    'short_ids', json(COALESCE(json_extract(settings_json, '$.security.reality.short_ids'), '[]')),
    'udp', CASE WHEN json_extract(settings_json, '$.udp') THEN json('true') ELSE json('false') END
  )
WHERE protocol = 'vless'
  AND COALESCE(json_extract(settings_json, '$.decryption'), 'none') IN ('', 'none')
  AND json_extract(settings_json, '$.transport.type') = 'tcp'
  AND json_extract(settings_json, '$.security.type') = 'reality';
