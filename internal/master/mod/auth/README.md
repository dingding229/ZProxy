# auth：管理员认证与会话

## 职责

管理员首次初始化、密码登录、限速与锁定、两步验证和恢复码、会话与缓存、后台路径及 API 鉴权。门户账号及会话由 users 负责。恢复维护屏障和通用请求体读取仍由 server 管理，审计和告警由 ops 记录。

## 数据表

- 独占写入：`admins`（凭据、版本和 TOTP 状态）、`admin_recovery_codes`（一次性恢复码摘要与使用时间）、`sessions`（管理员会话）。
- `settings`：`CreateSessionIfCredentialMatches` 在原事务内核对数据库实例；锁定状态、密钥指纹及管理路径走 `platform/db`。`Repository.BumpAuthEpochTx` 由 store 注入，在凭据变更事务中递增认证代次，提交后按原顺序失效缓存。
- 内部联表：`GetSessionWithAdmin` 用一次查询读取会话和管理员。清理任务通过注入的 `DeleteExpiredUserSessions` 清理过期门户会话，不直接写 users 的表。
- 迁移：`migrations/sqlite/00001_init.sql`，沿用全局 goose 顺序。

## 对外接口

- `Repository` 提供 `Admin`、`Session`、恢复码及 TOTP 步进读写。`CreateInitialAdmin` 在事务内复核首次初始化条件；`CreateSessionIfCredentialMatches` 核对预期凭据版本、TOTP 状态和数据库实例，不匹配不创建会话。`ClearCandidateSessions` 只操作恢复方传入的候选数据库。
- `NewService` 接收仓库、配置、日志和 `Option`；`WithNow`、`WithBcryptCost`、`WithSecretKey`、`WithOnKeyMismatch` 注入时钟、成本、密钥及不匹配回调。`InitSetupKey`、`NeedsSetup`、`SetupAdmin`、`ClearSetupKey` 处理初始化；`GenerateSetupKey`、`NormalizeSetupKey`、`ValidateAdminUsername`、`ValidateAdminPassword` 供 CLI 和 HTTP 共用。
- `Login`、`LoginStep1`、`VerifyLoginTOTP` 返回登录或挑战结果；`NewRateLimiter` 和 `NewDefaultLoginAuditThrottler` 分别控制请求和失败审计。普通凭据错误、限速、锁定和无效挑战沿用 `ErrInvalidCredentials`、`ErrRateLimited`、`ErrAccountLocked`、`ErrInvalidChallenge`，HTTP 保持原映射。
- `Authenticate` 校验令牌并返回管理员与令牌摘要。`WithSession`、`SessionFromContext` 供其他 handler 读写上下文；`WithAuthDBGen`、`AuthDBGenFromContext`、`AuthDBInstanceIDFromContext` 传递恢复代次及实例。`Logout`、`InvalidateSession*`、`InvalidateOtherAdminSessions`、`InvalidateAdminSessions`、`InvalidateAllSessions`、`StartSessionCleanup` 负责失效和清理。
- `SetSessionCookie` 和 `ClearSessionCookie` 维护 `zp_session`：路径由 `SetCookiePath` 和 `JoinBaseAndAdminPath` 决定，MaxAge 取配置的会话 TTL，HttpOnly、SameSite=Lax，Secure 由 `IsSecureRequest` 判断。`ValidateAdminPath`、`MatchesAdminPath`、`ReservedAdminPath` 共用原路径约束。
- `ChangePassword`、`ChangePasswordWithTOTP`、`VerifyAdminTOTP`、`SetupTOTP`、`EnableTOTP`、`DisableTOTP`、`RegenerateRecoveryCodes` 处理敏感操作。`ResetAdminPassword`、`ResetAdminTOTP`、`UnlockAdmin` 为 CLI 入口。`CheckSecretKey`、`RegisterKeyMismatchHook`、`ClearMemoryStateOnRestore`、`OnDatabaseRestored` 处理密钥和恢复生命周期。
- `RandomToken`、`RandomPassword`、`HashToken`、`HashPassword`、`VerifyPassword`，TOTP 编解码、OTP URI、HOTP/TOTP 生成与校验、恢复码生成与摘要，以及密钥加载、派生、指纹、加解密函数保留原输入和返回值，门户等调用方复用。`HTTP.WithAdminPath`、`HTTP.WithAPIGuard` 按原服务链工作；`ReleaseBeforeWrite` 供管理员和门户在写响应前释放读票。

`HTTP.Register` 的初始化及登录入口按原 guard 规则放行，其他接口要求管理员会话；写请求沿用原请求头及内容类型检查。无新增 wire 消息。

- `GET, POST /api/auth/setup`
- `POST /api/auth/login`
- `POST /api/auth/logout`
- `GET /api/auth/me`
- `PUT /api/auth/password`
- `GET /api/auth/sessions`
- `DELETE /api/auth/sessions/{id}`
- `POST /api/auth/sessions/revoke-others`
- `POST /api/auth/login/totp`
- `POST /api/auth/totp/setup`
- `POST /api/auth/totp/enable`
- `POST /api/auth/totp/disable`
- `POST /api/auth/totp/recovery-codes`

## 依赖

`server/auth_module.go` 注入 `ops.HTTPHooks`、`ops.Service`、路径原子值、维护屏障、请求元数据与历史上下文。`store.AuthRepository` 注入数据库、认证代次、审计及门户清理回调。共享依赖为 `platform/db`、`config`、`wire`、`logx`、`safego`。旧 `master/auth` 包仅保留兼容入口。

## 验证

从仓库根目录使用测试服务器脚本。需要独立测试容器、网络、空闲端口及脚本准备的 Demo 数据，无额外手工步骤。

```sh
scripts/dev/go.sh test -count=1 ./internal/master/mod/auth/... ./internal/master/server/ ./internal/master/store/
CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./internal/master/mod/auth/...
scripts/dev/regress.sh setup1 e3 tp1 m4b v9h sec1 ui
```

重点场景：

- `setup1`：首次管理员初始化。
- `e3`：管理员 TOTP 和登录记录。
- `tp1`：可信代理与请求来源。
- `m4b`：会话及管理接口。
- `v9h`：后台路径。
- `sec1`：安全回归。
- `ui`：管理端登录与页面交互。

其他直接使用管理员认证接口建立或验证会话的脚本（并非都专项断言本模块）：

`a1`、`als1`、`bkr1`、`d2`、`dcy1`、`diag1`、`e2`、`e4`、`extentry1`、`extsub1`、`f1`、`f1b`、`f2`、`f3`、`f4`、`fwdhop1`、`fwdip1`、`h1`、`ib1`、`ipl1`、`iplc1`、`log1`、`lowmem1`、`m1`、`m2`、`m3`、`m4`、`m5`、`m6`、`m7`、`m8`、`nf1`、`nf2`、`nf3`、`nftmiss1`、`owrt1`、`p1`、`pg2`、`pg3`、`pk1`、`portchk1`、`rel2`、`relayaddr1`、`rl2`、`rs1`、`sna1`、`snc1`、`snsniff1`、`sockscred1`、`sp1`、`sq1`、`subl1`、`subn1`、`t1`、`td1`、`topo1`、`topoui1`、`ub1`、`upd1`、`v9a`、`v9b`、`v9c`、`v9d`、`v9e`、`v9g`、`x1`、`x2`。
