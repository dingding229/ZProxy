# certs：证书与 DNS 凭据

## 职责
管理证书库、私钥、ACME DNS-01 签发续期和 DNS 凭据校验。入站配置的保存、Agent 配置组装与分发不属于本模块。

## 数据表
- 独占写入：`certificates`（证书材料、状态和续期信息）、`acme_accounts`（目录、邮箱和账户密钥）、`dns_credentials`（提供商及加密凭据）。
- 跨域读取：`GetCertificate`、`ListCertificates` 统计 `inbounds.cert_id`；`ListInboundsByCertID`、`DeleteCertificate` 联查 `inbounds` 与 `nodes`，返回引用名称并保护在用证书。`UpdateCertificateMaterialAndBumpNodes` 在同一事务查询受影响入站，用注入的 `BumpRevision` 更新节点版本；失败回滚，提交后由服务通知节点。ACME 设置走共享 settings。
- 迁移：`migrations/sqlite/00001_init.sql`，沿用全局 goose 顺序。

## 对外接口
- `Repository` 为管理端和订阅提供 `Certificate`、`CertInboundRef`、`ACMEAccount` 和 `DNSCredential` 的按 ID 查询、列表、创建、更新和删除等操作。`ListCertificatesByIDs` 批量解析订阅引用。重复、缺失和在用分别沿用 `db.ErrConflict`、`db.ErrNotFound`、`ErrCertInUse`。
- `NewService` 接收仓库、密钥操作、数据目录、日志和 `Option`。`WithNow`、`WithMasterKey`、`WithOnNodesChanged`、`WithAllowChallTestSrv`、`WithACMEHTTPClient`、`WithRenewFunc` 注入时钟、密钥、变更通知和 ACME 行为。`EncryptKey`、`DecryptKey`、`HandleKeyMismatch`、`ReloadKeyCache` 供恢复和密钥管理使用；`ResolveCertMaterial`、`ResolveInboundSettings` 供配置组装使用。
- `ParseAndValidateBundle`、`GenerateSelfSigned` 校验或生成 PEM 并返回 `CertMeta`；`ExtractCertIDFromSettings`、`ExtractTLSServerNameFromSettings`、`ExtractCertDomainsFromPEM`、`CertCoversDomain` 和 TLS 域名规范化函数供入站引用检查使用。
- `Start`、`CheckRenewals` 驱动巡检，`StartACMEIssue`、`StartRenew`、`GetTask` 按任务 ID 交互；`GetACMEConfig`、`SetACMEConfig` 和 `VerifyDNSCredential` 供 HTTP 使用。`DNSProvider` 由 Cloudflare 或测试服务实现。没有独立 wire 消息，沿用节点配置变更通知。

`HTTP.Register` 由 server 在原管理端中间件下注册以下管理员接口：

- `GET /api/certificates`
- `GET /api/certificates/tasks/{id}`
- `POST /api/certificates/upload`
- `POST /api/certificates/selfsigned`
- `POST /api/certificates/acme`
- `GET, PUT, DELETE /api/certificates/{id}`
- `POST /api/certificates/{id}/renew`
- `GET, POST /api/dns-credentials`
- `PUT, DELETE /api/dns-credentials/{id}`
- `POST /api/dns-credentials/{id}/verify`
- `GET, PUT /api/acme-settings`

## 依赖
`server` 注入 `ops.HTTPHooks`、节点通知和仓库；旧包构造器传入 `ops.SecretCodec`。续期失败经 `ops.Emit` 上报 `EventCertRenewFailed`。共享层使用 `platform/db`、`wire`、`safehttp`、`logx`、`safego`、`watchdog`。

## 验证

从仓库根目录通过测试服务器脚本执行：

```sh
scripts/dev/go.sh test -count=1 ./internal/master/mod/certs/... ./internal/master/server/ ./internal/master/store/
CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./internal/master/mod/certs/...
scripts/dev/regress.sh rs1 m7 e4 dcy1 ui
```

需要测试服务器容器环境及空闲测试端口；使用脚本准备的隔离网络和测试数据，无额外手工步骤。

- `rs1`：Reality 引用上传证书。
- `m7`：TLS 订阅与客户端连通。
- `e4`：证书库、Pebble DNS-01、热重载与引用保护。
- `dcy1`：Reality 诱饵站点证书。
- `ui`：管理端界面回归。
