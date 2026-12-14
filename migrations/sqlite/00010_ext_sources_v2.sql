-- +goose Up
-- FIX-EXTSUB2（CS02/C06/C08/C09）：外部来源配置代次 + 原始解析缓存与处理后缓存分离。

ALTER TABLE user_ext_sources ADD COLUMN config_gen INTEGER NOT NULL DEFAULT 1;
ALTER TABLE user_ext_cache ADD COLUMN raw_json_enc TEXT NOT NULL DEFAULT '';
ALTER TABLE user_ext_cache ADD COLUMN config_gen INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE user_ext_cache DROP COLUMN config_gen;
ALTER TABLE user_ext_cache DROP COLUMN raw_json_enc;
ALTER TABLE user_ext_sources DROP COLUMN config_gen;
