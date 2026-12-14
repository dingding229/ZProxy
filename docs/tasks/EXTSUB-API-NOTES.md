# EXTSUB 前后端接口对齐说明

供前端会话与后端会话共享，严格以 `docs/tasks/EXTSUB.md` 第 7 节为准，补充具体字段名与边界约定：

## 1. 全局设置（`GET /api/settings` & `PUT /api/settings`）
- `portal_ext_sources_enabled`: `boolean`（DB key `portal.ext_sources_enabled`，默认 `false`）
- `portal_ext_sources_max_sources`: `number`（DB key `portal.ext_sources_max_sources`，默认 `10`，范围 `1..100`）
- `portal_ext_sources_max_nodes`: `number`（DB key `portal.ext_sources_max_nodes`，默认 `500`，范围 `10..5000`）
- `portal_ext_sources_max_bytes`: `number`（DB key `portal.ext_sources_max_bytes`，默认 `2097152` 即 2 MiB，范围 `65536..10485760`）
- `portal_ext_sources_fetch_timeout_sec`: `number`（DB key `portal.ext_sources_fetch_timeout_sec`，默认 `15`，范围 `3..60`）
- `portal_ext_sources_min_refresh_min`: `number`（DB key `portal.ext_sources_min_refresh_min`，默认 `30`，范围 `5..1440`）
- `portal_ext_sources_default_refresh_min`: `number`（DB key `portal.ext_sources_default_refresh_min`，默认 `360`，范围 `min_refresh_min..10080`）

## 2. 管理端用户接口
- `GET /api/users/{id}` 与 `PUT /api/users/{id}` 返回的用户详情新增：
  - `ext_sources_allowed`: `"inherit" | "allow" | "deny"`（默认 `"inherit"`）
  - `ext_merge_enabled`: `boolean`
  - `ext_merge_position`: `"before" | "after"`
- `PUT /api/users/{id}` 请求体新增可选字段 `ext_sources_allowed?: "inherit" | "allow" | "deny"`。
- `GET /api/users/{id}/ext-sources`：只读，返回数组（与门户列表项结构相同，无 `url` 原文和 `content`，仅保留 `url_host` 脱敏主机名）：
  ```json
  [
    {
      "id": 1,
      "kind": "url",
      "name": "我的机场",
      "url_host": "sub.example.com",
      "ua_mode": "default",
      "enabled": true,
      "sort": 10,
      "options": { "prefix": "", "suffix": "", "include_regex": "", "exclude_regex": "", "rename_rules": [], "dedupe": false },
      "refresh_interval_min": 360,
      "last_fetch_at": 1734180000,
      "last_status": "ok",
      "last_error": "",
      "node_count": 12,
      "skipped_count": 1,
      "created_at": 1734170000,
      "updated_at": 1734180000
    }
  ]
  ```

## 3. 门户接口（均挂载 `withPortalAuth`）
- `GET /api/portal/ext-settings`：**始终返回 200**（即使全局关闭或用户被禁止，以便前端展示功能未开启提示）：
  ```json
  {
    "feature_enabled": false,
    "allowed": false,
    "merge_enabled": false,
    "merge_position": "after",
    "limits": {
      "max_sources": 10,
      "max_nodes": 500,
      "max_bytes": 2097152,
      "min_refresh_min": 30,
      "default_refresh_min": 360
    }
  }
  ```
- 权限判定统一语义（CS05）：全局开关 `portal.ext_sources_enabled` 作为默认权限——用户覆写 `allow` 在全局关闭时依然生效（`allowed = true`），用户覆写 `deny` 在全局开启时禁止使用（`allowed = false`），`inherit` 跟随全局开关。
- 其余所有 `/api/portal/ext-*` 接口（含 `PUT /api/portal/ext-settings` 及全部 `/api/portal/ext-sources*`）在 `!allowed` 时一律返回 HTTP `403`，`error.code = "feature_disabled"`。
- 请求体上限（C10）：`POST /api/portal/ext-sources`、`PUT /api/portal/ext-sources/{id}`、`POST /api/portal/ext-sources/preview` 使用独立上限 `clamp(portal_ext_sources_max_bytes * 1.5, 1 MiB, 16 MiB)`，确保在管理端配置的 `max_bytes` 以内的手动节点内容可完整提交。
- 管理端订阅预览（C24）：`GET /api/users/{id}/subscription?preview=1` 仅包含 ZProxy 自身节点，不合并用户个人外部节点（外部节点仅在用户本人 `/sub/{token}` 订阅中输出）。
- 来源摘要新增 `syncing: boolean` 字段（表示该来源当前是否有后台拉取在排队或执行中，供门户前端短轮询直到收敛）。
- `ua_mode` 取值：`"default"`（`ZProxy-ExtSub/1.0`）或 `"clash"`（`clash.meta`），默认 `"default"`。
- `GET /api/portal/ext-sources` 返回来源数组 `[]`。
- `POST /api/portal/ext-sources` 返回 HTTP `201` 与创建后的来源对象（同 `GET /api/portal/ext-sources/{id}`，含 `url`/`content`），若 `kind=url` 创建后立即异步拉取，若 `kind=manual` 同步解析并写入缓存。
- `GET /api/portal/ext-sources/{id}` 返回来源对象 + 完整 `url`（`kind=url`）或 `content`（`kind=manual`）。
- `POST /api/portal/ext-sources/{id}/refresh`：成功返回刷新后的来源对象；每来源每 5 分钟超过 1 次返回 HTTP `429`（`code: "rate_limited"`）。
- `GET /api/portal/ext-sources/{id}/nodes` 与 `POST /api/portal/ext-sources/preview` 均返回数组：
  ```json
  [
    {
      "name": "HK 01",
      "type": "vless",
      "server": "1.2.3.4",
      "port": 443,
      "supported_targets": ["clash", "mihomo", "stash", "singbox", "surge", "qx", "loon", "egern", "shadowrocket", "v2ray", "uri"],
      "skipped_reason": ""
    }
  ]
  ```
  跳过的不支持协议节点会带非空 `skipped_reason`（且 `supported_targets` 为 `[]`）。
- `POST /api/portal/ext-sources/preview` 每用户每分钟最多 6 次，超限返回 HTTP `429`（`code: "rate_limited"`）。
