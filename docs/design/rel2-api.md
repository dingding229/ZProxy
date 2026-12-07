> 已合并至 docs/API.md，以 API.md 为准

# 主控与 Agent 独立版本 API 文档（REL2）

> 供 T3 在 UI-F2 页面对接：展示 Agent 版本来源与兼容性、手动触发检查更新、配置 Agent 发布源。

## 1. 列出 Agent 可用版本

`GET /api/agent-releases`

响应 `200 OK`：

```json
{
  "latest": "0.0.2",
  "releases": [
    {
      "version": "0.0.2",
      "created_at": 1796600200,
      "published_at": 1796600200,
      "source": "downloaded",
      "signed": true,
      "protocol_version": 1,
      "min_master_version": "0.0.1",
      "compatible": true,
      "files": {
        "linux-amd64": { "url": "zproxy-agent-linux-amd64", "sha256": "...", "size": 31500000 },
        "linux-arm64": { "url": "zproxy-agent-linux-arm64", "sha256": "...", "size": 29300000 }
      }
    },
    {
      "version": "0.0.1",
      "created_at": 1796600000,
      "published_at": 1796600000,
      "source": "bundled",
      "signed": true,
      "protocol_version": 1,
      "compatible": true,
      "files": {}
    }
  ]
}
```

新增字段说明：
- `source`：`"downloaded"`（主控运行时从发布源下载至数据卷）或 `"bundled"`（镜像内置）；同一版本同时存在时以数据卷 `"downloaded"` 为准。
- `published_at`：发布时间（Unix 秒，与 `created_at` 对齐）。
- `protocol_version` / `min_master_version`：Agent 清单声明的协议版本与最低主控版本（旧清单缺失时省略且视为兼容）。
- `compatible` / `incompat_reason`：是否与当前主控兼容；不兼容时给出原因，且 `latest` 仅取最新兼容版本。对不兼容版本发起升级将返回 `400 incompatible_release`。

## 2. 立即检查 Agent 发布源更新

`POST /api/agent-releases/check`（需管理员登录 + `Content-Type: application/json`）

响应 `200 OK`：

```json
{
  "source": "https://github.com/dingding229/ZProxy/releases",
  "checked": 2,
  "downloaded": ["0.0.2"],
  "skipped": ["0.0.1"],
  "rejected": [
    { "version": "0.0.3", "reason": "signature verification failed: release: signature verification failed" }
  ],
  "releases": [ ... ],
  "latest": "0.0.2"
}
```

- 验签失败或 SHA-256 校验失败的版本会自动丢弃（不落盘），并写入 `events` 表（`type = "agent_release.verify_failed"`）。
- 主控同时内置每 6 小时自动巡检。

## 3. 系统设置：Agent 发布源

`GET /api/settings` 与 `PUT /api/settings` 新增字段：

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `agent_release_source` | string | `"https://github.com/dingding229/ZProxy/releases"` | 发布源地址；传 `"off"` 关闭自动/手动拉取；传 `""` 恢复默认值；支持 GitHub Releases 或自定义 HTTP/HTTPS JSON 源 |
| `agent_release_proxy` | string | `""` | 可选拉取代理（支持 `http://`、`https://`、`socks5://`、`socks5h://`） |
