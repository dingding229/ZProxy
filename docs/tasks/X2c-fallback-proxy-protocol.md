# X2c：#12 回落支持 PROXY protocol（xver）

负责会话：T1　依赖：X2b　允许修改契约：**是，仅限** `internal/wire/wire.go` 的 `FallbackRule` 增加一个字段

## 背景
X2b 的 VLESS 回落规则固定 `Xver: 0`，回落到本机 XHTTP 入站的连接来源显示为 127.0.0.1，
导致 XHTTP 入站的在线 IP、日志来源 IP、按 IP 限制都失真。

## 任务
1. 契约：`FallbackRule` 增加 `Xver int \`json:"xver,omitempty"\``（0 关闭，1/2 为 PROXY protocol v1/v2），更新注释。
2. agent：`buildVLESSFallbacks` 透传 xver，只接受 0/1/2。
3. 接收端：回落目标 XHTTP 入站要能解析 PROXY protocol 头并把真实客户端地址作为来源。
   - 仅当连接来自回环地址时才信任 PROXY 头，外部直连该端口时带 PROXY 头要拒绝或忽略（写明选择）；
   - 不带 PROXY 头的回环连接要兼容（升级过渡期）。
   需要新增入站设置项的话，写新迁移 `000NN_*.sql`，不要改 00001。
4. 主控：`xhttp_split.go` 自动生成的默认回落规则改用 xver=2，并同时让对应 XHTTP 入站启用接收；老数据通过迁移或下发时补齐。校验 xver 取值。
5. 测试：单元测试覆盖解析与信任边界；扩展 `scripts/dev/e2e-x2.sh`，断言 XHTTP 入站看到的来源 IP 是客户端容器 IP 而不是 127.0.0.1（通过在线 IP 接口或日志）。
6. 更新 `docs/manual-tests.md` #12 相关说明与 `docs/design/` 中的回落描述。
7. 回归：`scripts/dev/regress.sh x2 x1 m4`，race 单测通过。

## 验收
- x2 断言来源 IP 正确；外部伪造 PROXY 头不被信任；x1、m4 不回退。
