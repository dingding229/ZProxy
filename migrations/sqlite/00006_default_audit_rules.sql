-- +goose Up
-- 扩展 access_rules.match_type 支持 domain_regex，并写入内置默认审计规则（幂等，不重复插入）。

CREATE TABLE access_rules_new (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT    NOT NULL DEFAULT '',
    match_type TEXT    NOT NULL CHECK (match_type IN ('domain','domain_suffix','domain_keyword','domain_regex','ip_cidr','port','protocol')),
    pattern    TEXT    NOT NULL,
    action     TEXT    NOT NULL DEFAULT 'block' CHECK (action IN ('block','log')),
    scope_type TEXT    NOT NULL DEFAULT 'global' CHECK (scope_type IN ('global','plan','user')),
    scope_id   INTEGER NOT NULL DEFAULT 0,
    priority   INTEGER NOT NULL DEFAULT 100,
    enabled    INTEGER NOT NULL DEFAULT 1,
    remark     TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

INSERT INTO access_rules_new (id, name, match_type, pattern, action, scope_type, scope_id, priority, enabled, remark, created_at, updated_at)
SELECT id, name, match_type, pattern, action, scope_type, scope_id, priority, enabled, remark, created_at, updated_at
FROM access_rules;

DROP TABLE access_rules;
ALTER TABLE access_rules_new RENAME TO access_rules;

CREATE INDEX idx_access_rules_priority ON access_rules(priority ASC, id ASC);
CREATE INDEX idx_access_rules_scope ON access_rules(scope_type, scope_id);

-- 内置默认审计规则（优先级 1000 起，位于用户自建规则之后；全局拦截；幂等插入）
INSERT INTO access_rules (name, match_type, pattern, action, scope_type, scope_id, priority, enabled, remark, created_at, updated_at)
SELECT 'BT/P2P 特征', 'domain_regex', '(BitTorrent|protocol|torrent|peer_id=|info_hash|get_peers|find_node|announce_peer|announce\.php\?passkey=)', 'block', 'global', 0, 1000, 1, '内置默认审计规则', CAST(strftime('%s','now') AS INTEGER), CAST(strftime('%s','now') AS INTEGER)
WHERE NOT EXISTS (
    SELECT 1 FROM access_rules
    WHERE name = 'BT/P2P 特征'
      AND pattern = '(BitTorrent|protocol|torrent|peer_id=|info_hash|get_peers|find_node|announce_peer|announce\.php\?passkey=)'
);

INSERT INTO access_rules (name, match_type, pattern, action, scope_type, scope_id, priority, enabled, remark, created_at, updated_at)
SELECT '迅雷与 P2P 下载', 'domain_regex', '(^|\.)(xunlei|thunder|sandai|00cdn|88cdn|p2p|ed2k|magnet|tracker|bttrack)(\.|$)', 'block', 'global', 0, 1010, 1, '内置默认审计规则', CAST(strftime('%s','now') AS INTEGER), CAST(strftime('%s','now') AS INTEGER)
WHERE NOT EXISTS (
    SELECT 1 FROM access_rules
    WHERE name = '迅雷与 P2P 下载'
      AND pattern = '(^|\.)(xunlei|thunder|sandai|00cdn|88cdn|p2p|ed2k|magnet|tracker|bttrack)(\.|$)'
);

INSERT INTO access_rules (name, match_type, pattern, action, scope_type, scope_id, priority, enabled, remark, created_at, updated_at)
SELECT '敏感站点', 'domain_regex', '(^|\.)(minghui|epochtimes|ntdtv|soundofhope|falundafa|zhengjian|dajiyuan|tuidang|shenyun|ganjingworld|aboluowang|secretchina|bannedbook|pincong|mohu|rfa|voachinese|chinadigitaltimes|boxun|creaders|dongtaiwang|wujieliulan|edoors|renminbao|kanzhongguo)\.(org|com|net|rocks|cc|tv)', 'block', 'global', 0, 1020, 1, '内置默认审计规则', CAST(strftime('%s','now') AS INTEGER), CAST(strftime('%s','now') AS INTEGER)
WHERE NOT EXISTS (
    SELECT 1 FROM access_rules
    WHERE name = '敏感站点'
      AND pattern = '(^|\.)(minghui|epochtimes|ntdtv|soundofhope|falundafa|zhengjian|dajiyuan|tuidang|shenyun|ganjingworld|aboluowang|secretchina|bannedbook|pincong|mohu|rfa|voachinese|chinadigitaltimes|boxun|creaders|dongtaiwang|wujieliulan|edoors|renminbao|kanzhongguo)\.(org|com|net|rocks|cc|tv)'
);

INSERT INTO access_rules (name, match_type, pattern, action, scope_type, scope_id, priority, enabled, remark, created_at, updated_at)
SELECT '矿池', 'domain_regex', '(^|\.)(pool|mining|miner|hashvault|nanopool|f2pool|antpool|nicehash|minexmr|supportxmr)(\.|$)', 'block', 'global', 0, 1030, 1, '内置默认审计规则', CAST(strftime('%s','now') AS INTEGER), CAST(strftime('%s','now') AS INTEGER)
WHERE NOT EXISTS (
    SELECT 1 FROM access_rules
    WHERE name = '矿池'
      AND pattern = '(^|\.)(pool|mining|miner|hashvault|nanopool|f2pool|antpool|nicehash|minexmr|supportxmr)(\.|$)'
);

INSERT INTO access_rules (name, match_type, pattern, action, scope_type, scope_id, priority, enabled, remark, created_at, updated_at)
SELECT '安全软件与测速', 'domain_regex', '(^|\.)(360\.cn|360safe\.com|qihoo\.com|guanjia\.qq\.com|speedtest\.net|fast\.com)(\.|$)', 'block', 'global', 0, 1040, 1, '内置默认审计规则', CAST(strftime('%s','now') AS INTEGER), CAST(strftime('%s','now') AS INTEGER)
WHERE NOT EXISTS (
    SELECT 1 FROM access_rules
    WHERE name = '安全软件与测速'
      AND pattern = '(^|\.)(360\.cn|360safe\.com|qihoo\.com|guanjia\.qq\.com|speedtest\.net|fast\.com)(\.|$)'
);

INSERT INTO access_rules (name, match_type, pattern, action, scope_type, scope_id, priority, enabled, remark, created_at, updated_at)
SELECT 'BitTorrent 协议', 'protocol', 'bittorrent', 'block', 'global', 0, 1050, 1, '内置默认审计规则', CAST(strftime('%s','now') AS INTEGER), CAST(strftime('%s','now') AS INTEGER)
WHERE NOT EXISTS (
    SELECT 1 FROM access_rules
    WHERE name = 'BitTorrent 协议'
      AND pattern = 'bittorrent'
);

-- +goose Down
DELETE FROM access_rules
WHERE remark = '内置默认审计规则'
  AND name IN (
    'BT/P2P 特征',
    '迅雷与 P2P 下载',
    '敏感站点',
    '矿池',
    '安全软件与测速',
    'BitTorrent 协议'
  );
