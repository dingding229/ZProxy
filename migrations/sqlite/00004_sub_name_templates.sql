-- +goose Up
-- 若库里保存的订阅节点名称模板仍等于旧默认值，迁移为新默认值。
UPDATE settings
   SET value = '{flag} {landing} | {protocol}'
 WHERE key = 'sub.name_template_direct'
   AND value = '{name}';

UPDATE settings
   SET value = '{flag} {entry} -> {landing} | {protocol}'
 WHERE key = 'sub.name_template_relay'
   AND value = '{relay} → {name}';

-- +goose Down
UPDATE settings
   SET value = '{name}'
 WHERE key = 'sub.name_template_direct'
   AND value = '{flag} {landing} | {protocol}';

UPDATE settings
   SET value = '{relay} → {name}'
 WHERE key = 'sub.name_template_relay'
   AND value = '{flag} {entry} -> {landing} | {protocol}';
