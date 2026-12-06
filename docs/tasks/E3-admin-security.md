# 任务单 E3：管理员两步验证（TOTP）与登录记录

先读：`AGENTS.md`、`docs/design/extensions.md`、`internal/master/auth/`、`internal/master/server/auth.go`。
已有能力：登录失败限速（`auth.RateLimiter`）、会话列表和踢下线、登录失败审计。**不要重做这些**。

规则：
- **不改 `internal/wire/`，不改 `web/`**（UI 之后由 T2 做）。
- 只动以下位置：
  - `internal/master/auth/`；
  - `internal/master/server/auth.go`（以及新文件 `auth_totp.go`）；
  - `internal/master/store/` 下与管理员相关的文件；
  - 新迁移；
  - 测试和 `scripts/dev/e2e-e3.sh`。
- 迁移编号用 `00008`。F1 会给 goose 开启 AllowOutofOrder；如果你交付时它还没落地，在报告里说明，由我协调。
- 不引入新依赖：TOTP 按 RFC 6238 / RFC 4226 用标准库自己实现，就几十行。

## 1. TOTP
- 参数：SHA1、6 位、30 秒步长，校验时允许前后各 1 个步长。同一步长内的验证码只能用一次（记录最后使用的步长，防重放）。
- 密钥：
  - 20 字节随机数，用 base32 展示。
  - 数据库里加密存储，不存明文：用 AES-GCM，密钥由主控已有的密钥材料派生。没有现成的就在数据目录下生成 `secret.key`（0600），在报告里说明。
- 接口（都需要登录）：
  - `POST /api/auth/totp/setup`：生成待确认的密钥，返回 `secret`（base32）和 `otpauth://` URI（issuer=`ZProxy`，account=用户名）。待确认的密钥 10 分钟后失效，未确认时不生效。
  - `POST /api/auth/totp/enable` `{code}`：确认后启用，返回 10 个一次性**恢复码**（格式 `xxxx-xxxx`，只在这里返回一次，数据库只存哈希）。
  - `POST /api/auth/totp/disable` `{password, code}`：code 可以是 TOTP 或恢复码。
  - `POST /api/auth/totp/recovery-codes` `{password, code}`：重新生成恢复码，旧的全部作废。
  - `GET /api/auth/me` 增加 `totp_enabled`、`recovery_codes_left`。
- 登录流程：
  1. 密码正确且启用了 TOTP 时，`POST /api/auth/login` 不发会话，返回 200 `{totp_required: true, challenge: "<随机令牌>"}`。challenge 5 分钟有效，只存在内存里，最多可以用 5 次。
  2. `POST /api/auth/login/totp` `{challenge, code}`：code 是 TOTP 或恢复码，成功后发会话（和现在的登录响应一致）。
  3. TOTP 失败计入同一个 IP 限速，审计原因写 `invalid_totp`。用恢复码登录也写审计，并带上剩余数量。
- 改密码时如果启用了 TOTP，也要求提交 `code`。
- **紧急关闭**：主控加命令行子命令 `zproxy-master admin reset-totp --username <name>`，直接操作数据库关闭两步验证，用于丢了手机又丢了恢复码的情况。不经过 HTTP。

## 2. 登录记录
- `GET /api/auth/login-history?before_id=&limit=`：从审计日志里取 `auth.login`、`auth.login_failed`、TOTP 相关事件，返回时间、IP、User-Agent、结果和原因。
- 每次成功登录记录 IP 和 User-Agent。会话列表已有的字段不变。

## 3. 测试
- 单元测试（`-race`）：
  - RFC 6238 附录的测试向量；
  - 时间窗口和重放；
  - 恢复码一次性；
  - challenge 的过期和次数；
  - 加密存储的往返；
  - 限速联动；
  - reset-totp 子命令。
- `scripts/dev/e2e-e3.sh`（测试环境有锁）：用 curl 加一个算 TOTP 的小工具（可以是 `go run` 的测试辅助程序，放 `scripts/dev/` 下）跑完整流程：
  1. setup，然后 enable；
  2. 登出后重新登录，必须走 TOTP；
  3. 错误的 code 返回 401；
  4. 用恢复码登录成功，并且这个恢复码不能再用；
  5. disable；
  6. reset-totp 子命令。
- `e2e-m1` 必须仍然通过。

## 4. 交付
按 AGENTS.md §4 格式交付，附上接口示例和给前端的流程说明（登录页的第二步、设置页的启用流程、二维码用 otpauth URI 在前端生成），交给 T2。
