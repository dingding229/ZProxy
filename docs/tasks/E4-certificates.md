# 任务单 E4：证书管理（证书库 + Cloudflare DNS-01 ACME）

先读：
- `docs/design/extensions.md` §4；
- `docs/design/protocol-contract.md`（各协议的 TLS 字段）；
- E3 的 `secret.key` 和密钥派生实现：`internal/master/auth/` 下的加密工具，以及 T6 正在加的密钥指纹钩子。

规则：
- **不改 `internal/wire/`**：Agent 仍然收到内联的 `CertPEM` / `KeyPEM`，证书库只存在于主控。
- **不改 `web/`。**
- 新迁移的编号用当时下一个空闲编号。
- 依赖只用已批准的 `golang.org/x/crypto/acme`；DNS 接口自己用 `net/http` 实现。

## 1. 证书库
- 表 `certificates`：
  - 基本信息：`id`、`name`、`domains`（JSON 数组，第一个是主域名）、`source`（`upload` | `acme` | `selfsigned`）；
  - 证书内容：`cert_pem`、`key_pem_enc`（私钥用 secret.key 派生的子密钥加密，purpose=`zproxy-cert-key-v1`）、`not_before`、`not_after`、`issuer`、`fingerprint_sha256`；
  - ACME 相关：`acme_account_id`、`dns_credential_id`、`auto_renew`；
  - 续期状态：`last_renew_at`、`last_renew_error`、`next_renew_at`；
  - 时间戳：`created_at`、`updated_at`。
- 表 `dns_credentials`：`id`、`name`、`provider`（第一版只有 `cloudflare`）、`token_enc`（加密）、`zone_hint`、`created_at`。
- 表 `acme_accounts`：`id`、`directory_url`、`email`、`key_pem_enc`、`kid`、`created_at`。**一个 directory 加一个 email 对应一个账户，复用。**
- 任何响应都不返回私钥和 token。审计里显示为 `***`。
- 接入 E3 的密钥指纹钩子：密钥不匹配时，把 `key_pem_enc`、`token_enc` 解不开的记录标记为 `needs_reentry`（证书仍然可以下发：Agent 侧已有的 PEM 不受影响；但不能续期，也不能再下发给新入站），并在列表里显示。

## 2. 入站引用证书
- 所有用到 TLS 证书的入站，在原来内联 `cert_pem` / `key_pem` 的位置可以改填 `cert_id`：
  - vless / trojan / vmess 的 `security.type=tls`；
  - anytls 的 `security=tls`；
  - hysteria2。
- 两种写法二选一：同时提供返回 400，都不提供也返回 400。
- 主控里写一个公共函数 `resolveCertRef(settings) (certPEM, keyPEM, error)`。configbuild 下发前把 `cert_id` 展开成内联 PEM，**Agent 无感知**。
- 证书更新（续期、重新上传）时，在一个事务里递增所有引用它的入站所在节点的 revision。Hysteria2 已支持热替换，其他协议按现有逻辑重建入站。
- 删除被引用的证书返回 409 `cert_in_use`，并列出引用它的入站。
- 入站详情返回 `cert_ref: {id, name, domains, not_after}`。
- 改动方式：各协议校验文件里各加一处调用公共函数，不重写校验逻辑。

## 3. ACME（DNS-01）
- **Provider 接口**：`Present(ctx, fqdn, value)` / `CleanUp(ctx, fqdn, value)`。
  - 实现 `cloudflare`：API Token，按域名找 zone，创建 TXT 记录，完成后删除；
  - 再实现一个 `challtestsrv`，只在开发和测试中使用，调用 pebble-challtestsrv 的管理接口；**需要配置项显式开启**，生产默认不可用。
- **签发流程**：建账户或复用账户 → 下单 → 对每个域名做 DNS-01（等 TXT 生效：先查权威 NS，最多等 2 分钟）→ finalize → 下载证书链 → 入库。
  - 支持泛域名（`*.example.com`）。
  - 密钥类型：ECDSA P-256，默认值，也是第一版唯一选项。
- **目录地址**：默认 Let's Encrypt 生产环境；设置项可以切换到 staging 或自定义 directory，自定义用于测试。
- **续期**：
  - 后台任务每 12 小时检查一次，`not_after - 30天` 之后自动续期；
  - 失败时按指数退避重试（1 小时起，最长 24 小时），记录 `last_renew_error`，并写 error 日志和审计；
  - 到期前 14 天仍未成功的，在 `GET /api/certificates` 里标记 `expiring_soon`。
- **并发**：同一张证书同一时刻只允许一个签发或续期，其他请求返回 409 `cert_busy`。
- **耗时**：签发可能要 1–3 分钟。接口立即返回 202 和 `task_id`，`GET /api/certificates/tasks/{id}` 查询进度，状态为 `pending` / `running` / `succeeded` / `failed`，附带步骤日志（不含 token）。

## 4. API（都需要登录，并写审计）
- 证书：
  - `GET /api/certificates`（列表，带 `in_use_count`、`expiring_soon`、`needs_reentry`）；
  - `GET /api/certificates/{id}`（详情，带引用它的入站列表）；
  - `POST /api/certificates/upload` `{name, cert_pem, key_pem}`：校验证书和私钥匹配、证书链完整、未过期；
  - `POST /api/certificates/selfsigned` `{name, domains, days}`：取代 `tls-selfsigned` 的内联用法，旧接口保留；
  - `POST /api/certificates/acme` `{name, domains, dns_credential_id, email}` → 202；
  - `POST /api/certificates/{id}/renew` → 202；
  - `PUT /api/certificates/{id}`：改名称、`auto_renew`；
  - `DELETE /api/certificates/{id}`。
- DNS 凭据：
  - `GET/POST /api/dns-credentials`、`PUT/DELETE /api/dns-credentials/{id}`；
  - `POST /api/dns-credentials/{id}/verify`：用 token 调 Cloudflare 的 `/user/tokens/verify` 并列出可访问的 zone。
- ACME 设置：`GET/PUT /api/acme-settings`，包括 directory 和默认 email。

## 5. 测试
- **单元测试**（`-race`）：
  - 私钥和 token 加密存储的往返；
  - 上传校验（私钥不匹配、证书过期、证书链缺中间证书）；
  - `cert_id` 和内联两种写法的校验；
  - 引用变化时 revision 递增；
  - 删除时返回 `cert_in_use`；
  - 续期调度（注入时钟，验证退避）；
  - Cloudflare provider：用 `httptest` 模拟 Cloudflare API；
  - 并发互斥。
- **`scripts/dev/e2e-e4.sh`**（测试环境有锁，容器名 `zproxy-e4-*`）：
  1. 起 `letsencrypt/pebble` 和 `pebble-challtestsrv`（版本写死），把主控的 ACME directory 指向 pebble，DNS provider 用 challtestsrv，pebble 的根证书注入主控的信任设置（只在测试配置里）；
  2. 签发 `a.zproxy.test` 和 `*.zproxy.test`，查询任务直到成功；
  3. 建一个 Trojan TLS 入站，引用这张证书，用 sing-box 客户端带 `server_name=a.zproxy.test` 连通，并**校验证书（不跳过验证，信任 pebble 根证书）**；
  4. 手动 renew，证书指纹变化；Agent 收到新证书，客户端新建的连接拿到新证书；
  5. 删除被引用的证书返回 409；
  6. 上传一张自签证书，给 Hysteria2 入站引用，官方客户端能连通。
- **真实 Cloudflare 测试**：脚本 `scripts/dev/e4-cloudflare-check.sh`，需要用户提供测试域名和 token 文件路径，默认不运行，在报告里写使用方法。**token 不得出现在日志、报告或命令行参数里**，只从文件读取。

## 6. 交付
按 AGENTS.md §4 格式交付。另外附上：
- API 示例；
- 给前端的字段说明（交给 T2）；
- 迁移内容；
- 用户需要准备什么（Cloudflare 权限范围：Zone.DNS:Edit，只授权测试域名的 zone）。
