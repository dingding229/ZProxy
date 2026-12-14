# EXTSUB：用户门户「我的外部代理 / 订阅合并」（类 Sub-Store，Go 自研）

工作树：`/Volumes/SSD/项目/ZProxy/.wt/w40`（分支 extsub，基于 rel107）。并入 1.0.7。

**许可证红线**：Sub-Store 是 AGPL-3.0，**禁止复制、改写或翻译其任何源码**。只能参考公开的订阅格式规范和客户端文档自己实现。报告里要声明这一点。

## 1. 目标

用户在门户里添加两类来源，开启「合并到我的订阅」后，用户原来的 ZProxy 订阅链接会同时输出 ZProxy 节点和这些外部节点：
- 自己的其他订阅链接；
- 手动粘贴的节点（URI 或 Clash 片段）。

外部节点渲染复用现有 `internal/master/subscription` 的 11 种 target（clash、mihomo、stash、singbox、surge、qx、loon、egern、shadowrocket、v2ray、uri），以及客户端能力过滤。

## 2. 管理员控制（安全前提）

- **全局开关**：设置项 `portal.ext_sources_enabled`，默认关闭，放在设置的「订阅」页。
- **按用户覆盖**：`users.ext_sources_allowed`，取值 inherit / allow / deny。用户详情页可以设置。
- **限额**（全局设置，提供默认值）：
  - 每个用户最多 10 个来源；
  - 合并后外部节点最多 500 个；
  - 单个来源响应最大 2 MiB；
  - 拉取超时 15s；
  - 自动刷新间隔最小 30 分钟，默认 6 小时；
  - 手动刷新每个来源每 5 分钟最多 1 次。
- 管理员在用户详情页能看到来源列表：名称、类型、节点数、最后拉取状态。**URL 只显示主机名**，token 和路径要脱敏。

## 3. 数据（迁移 `00009_user_ext_sources.sql`）

- `user_ext_sources`
  - 字段：id、user_id（FK，用户删除时级联删除）、kind（'url' | 'manual'）、name、url_enc、content_enc、enabled、sort、
    options_json（prefix、suffix、include_regex、exclude_regex、rename_rules[≤20]{pattern,replace}、dedupe bool、udp_override?）、
    refresh_interval_min、last_fetch_at、last_status（ok / error / never）、last_error、node_count、skipped_count、created_at、updated_at。
  - url_enc 和 content_enc 用主控现有的加密方式存储（同证书私钥、出站密码的加密）。URL 里经常带 token。
- `user_ext_cache`：source_id 作主键，fetched_at，parsed_json_enc（解析后的节点 JSON，加密），etag。
- `users` 增加三列：
  - `ext_sources_allowed TEXT NOT NULL DEFAULT 'inherit'`
  - `ext_merge_enabled INTEGER NOT NULL DEFAULT 0`
  - `ext_merge_position TEXT NOT NULL DEFAULT 'after'`（取值 before / after）

所有 SQL 放在 `internal/master/store`（新文件 `ext_sources.go`）。

## 4. 拉取（SSRF 防护，重点）

- 新包 `internal/master/extsub`。
- 只允许 http/https。
- **拨号时校验 IP**（防 DNS rebinding）：在 net.Dialer Control 或自定义 DialContext 里，对每个实际连接的 IP 判断，拒绝以下地址：
  - loopback、私网、链路本地、CGNAT 100.64/10、组播、未指定地址；
  - 元数据地址 169.254.169.254、fd00:ec2::254；
  - 本机任何网卡地址；
  - 主控自己的面板域名对应的地址。
- 重定向最多 3 次，每一跳都重新校验。不支持代理环境变量（Proxy: nil）。
- 响应体上限，Content-Encoding 解压后也要限制（防 zip bomb）。
- UA 可选，默认 `ZProxy-ExtSub/1.0`；用户可选「伪装 Clash UA」（clash.meta），因为部分机场按 UA 返回不同格式。
- 并发：全局 worker 池最多 4 个；同一用户串行。
- 失败时保留上次缓存，记录 last_error（错误信息里不能带 URL 的 token）。
- 定时刷新接入现有 watchdog 任务机制。

## 5. 解析（自研，表驱动测试）

- **输入格式自动识别**：
  - base64 URI 列表；
  - 纯文本 URI 列表；
  - Clash / Mihomo YAML 的 `proxies:`；
  - sing-box JSON 的 `outbounds`；
  - Surge / Loon 的 `[Proxy]` 段（尽量支持，至少 ss、vmess、trojan、snell、hysteria2）。
- **URI 协议**：
  - ss（SIP002 和旧式 base64、plugin 参数）；
  - vmess（v2rayN base64 JSON）；
  - vless（含 reality、flow、ws、grpc、xhttp 参数）；
  - trojan；
  - hysteria2 / hy2；
  - anytls；
  - socks5 / socks；
  - http / https。
  - tuic、wireguard 这类内部 Node 模型不支持的协议：跳过，计入 skipped_count，预览里显示「不支持」。
- 解析结果映射到 subscription 的 Node 模型，标记 `Source = external`。外部节点不加 ZProxy 的 `{flag}` 模板，名称取自原始名称，再按来源选项处理。
- **处理流水线**（顺序固定）：
  1. include_regex / exclude_regex（RE2，长度 ≤ 512）；
  2. rename_rules；
  3. 加 prefix 和 suffix；
  4. 按来源去重，键为 type + server + port + 关键凭据哈希。
- 最终按 position 放在 ZProxy 节点之前或之后。和 ZProxy 节点或其他来源重名时，自动加 ` 2`、` 3` 去重。
- 对于用户个人来源，ZProxy 的审计、访问规则、流量统计都不适用（这些节点不经过 ZProxy）。门户里要写明这一点。

## 6. 订阅输出

- 用户的 `/sub/<token>` 和现有各种 target 参数不变。只有 `ext_merge_enabled=1`，并且全局开关和用户权限都允许时，才合并外部节点。
- 缓存来自拉取任务，**订阅请求本身不触发外部拉取**，避免订阅请求变慢或被放大利用。
- 渲染时按目标客户端的能力过滤外部节点，复用现有能力矩阵。
- Clash 系 target 的代理组：把外部节点加入现有 select 组，并新增一个「外部节点」分组（每个来源一组可选；默认只加一个总组）。
- 订阅头 `subscription-userinfo` 仍只反映 ZProxy 套餐流量。

## 7. 门户 API（都加 `s.withPortalAuth`，写接口沿用门户现有的 JSON / CSRF 约束）

```
GET    /api/portal/ext-settings          → {feature_enabled, allowed, merge_enabled, merge_position, limits:{max_sources,max_nodes,max_bytes,min_refresh_min}}
PUT    /api/portal/ext-settings          ← {merge_enabled?, merge_position?}
GET    /api/portal/ext-sources           → [{id,kind,name,url_host,enabled,sort,options,refresh_interval_min,last_fetch_at,last_status,last_error,node_count,skipped_count}]
POST   /api/portal/ext-sources           ← {kind,name,url?|content?,enabled,options,refresh_interval_min,ua_mode}  → 创建后立即异步拉取
GET    /api/portal/ext-sources/{id}      → 同上 + url（完整，仅本人可见）/content
PUT    /api/portal/ext-sources/{id}
DELETE /api/portal/ext-sources/{id}
POST   /api/portal/ext-sources/reorder   ← {ids:[...]}
POST   /api/portal/ext-sources/{id}/refresh   → 限频 429
GET    /api/portal/ext-sources/{id}/nodes     → 解析后节点预览 [{name,type,server,port,supported_targets[],skipped_reason?}]
POST   /api/portal/ext-sources/preview        ← 同 POST 体（不保存）→ 节点预览；限频每用户每分钟 6 次
```

- 严格按 user_id 隔离。访问他人的 id 一律返回 404。
- 功能关闭或用户无权限时，所有接口返回 403（`feature_disabled`）。

管理端 API：
- `GET /api/users/{id}/ext-sources`：只读，URL 脱敏；
- `PUT /api/users/{id}` 支持 `ext_sources_allowed`；
- 设置项走现有 `/api/settings`。

审计记录：
- 管理员修改开关或权限写入 audit_logs；
- 用户的增、删、改写入门户侧现有的审计或事件机制；如果门户没有审计，写 events。
- 中文动作标签要补到 `web/src/lib/audit.ts` 和 `EventsTab.tsx`，否则 `TestAuditAndEventLabelsCoverage` 会失败。

## 8. 门户 UI（新标签页「我的节点」或「外部订阅」，放在「订阅」旁边）

- 顶部：功能说明，「合并到我的订阅」开关，位置（ZProxy 节点之前 / 之后），限额用量。
- 来源列表（卡片或表格）：名称、类型（订阅链接 / 手动）、节点数、跳过数、最后更新时间和状态、启用开关、刷新、编辑、删除，支持拖拽排序。
- 新建或编辑使用抽屉或弹窗：
  - 类型切换；
  - URL 输入，或粘贴多行节点的文本域；
  - 名称；
  - UA 模式；
  - 刷新间隔；
  - 高级处理选项：包含 / 排除正则、重命名规则列表、前缀 / 后缀、去重；
  - 「预览」按钮展示解析结果表：节点名、协议、服务器:端口、支持的客户端、跳过原因。
- 空状态、错误状态（显示 last_error）、功能未开启（提示联系管理员）都要设计好。
- 风格与现有门户一致，亮色和暗色都要支持，390px 移动端可用，不能出现截断、溢出或遮挡。弹窗内的下拉框使用 Portal Select。
- 管理端：
  - 设置「订阅」页加全局开关和限额；
  - 用户详情加「外部订阅」只读卡片和权限下拉。

## 9. 测试与验收

- **Go 单测**：
  - 各格式和协议的解析，用表驱动，fixtures 自己构造，不使用任何真实机场数据；
  - 流水线：正则、重命名、去重、重名；
  - SSRF：私网、元数据地址、重定向到私网、DNS 解析到私网、超限、gzip 炸弹，都要被拒绝；
  - 用户隔离：A 访问 B 的 id 返回 404；
  - 订阅合并：各 target 输出中都包含外部节点，并按能力过滤；
  - 迁移：从 1.0.6 → rel107 → 00009 的升级测试，参考 migration_rel107_test.go。
- **e2e**：`scripts/dev/e2e-extsub1.sh`
  - 在 zproxy- 容器里起一个提供假订阅的 http 服务（zproxy- 网络内的私网地址）。注意 SSRF 会拦私网，测试时通过仅测试构建可用的环境变量白名单放行该测试主机（例如 `ZPROXY_EXTSUB_TEST_ALLOW_CIDR`，生产构建忽略或文档注明危险）。
  - 再验证默认配置下私网地址会被拒绝。
  - 覆盖添加、拉取、订阅合并输出（clash、singbox、uri）、关闭开关后不再合并、用户隔离。
- UI 冒烟：门户新标签的增删改、预览，管理端开关和权限，亮色截图（门户列表、编辑弹窗和预览、管理端卡片）。
- 回归：`regress.sh extsub1 subn1 subl1 ui`（最多 3 个并发，使用隔离镜像标签 zproxy:w40）。
- 文档：API.md、DB.md、DESIGN.md、DEPLOY.md（安全说明）、CHANGELOG [Unreleased]。
