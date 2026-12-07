# 任务单 X2：XHTTP 全部模式、VLESS Encryption、#12 上下行分离

执行会话：T1。先读：
- `docs/design/protocol-contract.md`（第 5、8–12 行及 §2 校验规则）；
- `docs/design/client-matrix.md` §1（第 5、8–12 行）和 §4（#12 的服务端形态）；
- X1 的实现（`internal/core/xray/`、`internal/master/server/inbound_validate_xray.go`）。

规则：
- **wire 已有字段**：`TransportSettings.Mode/Extra`、`VLESSSettings.Decryption`，第一、二部分不需要改 wire。第三部分需要的契约变更，按 §3 的流程先提议，我批准后再写。
- **不改 `web/`。**
- 迁移编号以 `docs/ROADMAP.md` §4 的预留表为准，X2 用 **00017**；不需要迁移就不用。

## 0. 先做：S1 小修（SQLite 写冲突）
- 你在 X1 里观察到的 `database is locked (517)`（`SQLITE_BUSY_SNAPSHOT`），原因是：deferred 事务先读后写，升级成写锁时快照已经过期。这种情况下 `busy_timeout` 不起作用。
- 修复：主库 DSN 加 `_txlock=immediate`，让所有 `BeginTx` 一开始就拿写锁，这样就会走 `busy_timeout` 等待。只读查询不走事务，不受影响。
- 加一个单元测试：16 个 goroutine 并发执行「读 → 写」事务各 50 次，`-race` 下没有任何 BUSY 错误。
- 把 e2e-x1 里为绕过这个问题加的 500 重试去掉，确认 e2e-x1 照样通过。
- 只改 `internal/master/store/store.go` 的打开参数，以及新的测试文件。

## 1. XHTTP 全部模式
- 入站支持 `transport.type=xhttp`，`mode` 为 `auto | packet-up | stream-up | stream-one`，可以和 `security` 的 `none | tls | reality` 组合（对应矩阵第 8–10 行）。
- `extra` 透传给 Xray。主控只校验它是 JSON 对象，并拒绝里面带 `downloadSettings`：那是客户端参数，不能出现在服务端。
- `security=none` 时，入站一般监听 `127.0.0.1` 给反代使用。校验规则：监听地址不是回环时给 warning（不拒绝），说明明文 XHTTP 应该放在反代或 CDN 后面。

## 2. VLESS Encryption（ENC）
- 允许的组合：`decryption ≠ none`，只能配 `tcp | xhttp` 加 `security=none`（矩阵第 5、11 行）。
- 主控提供 `POST /api/inbounds/vless-enc-keypair`：生成服务端 `decryption` 串和对应的客户端 `encryption` 串，参照 Xray `xray vlessenc` 的输出格式，用 Go 实现，不调用外部命令。
  - 客户端串保存在主控，供订阅使用；服务端串下发给 Agent；
  - 两个串都按密钥处理，列表接口不返回。
- 订阅侧：在 `docs/design/protocol-contract.md` 里补充「订阅需要的客户端参数」说明，交给 M7（T6）的后续小单。本单不改订阅代码。

## 3. #12 上下行分离：先出设计，不直接写代码
按 client-matrix §4.4 的思路，用「现有原子入站 + 回落」来组合，不另造一种新入站。先交一份设计说明 `docs/design/xhttp-split.md`，回答下面这些问题：
1. **服务端拓扑**：用一个 VLESS + XHTTP + `none` 入站，监听 `127.0.0.1`。两路流量都汇聚到它：
   - 上行：CDN → 用户自己的 nginx（h2c 或 `grpc_pass`）；
   - 下行：同节点 443 上的 REALITY 入口经回落进入。
   要用 e2e 实测确认：两路确实拼成一条流。
2. **回落怎么建模**：需要在 `VLESSSettings` 里加 `fallbacks`，还是用别的方式？给出具体的 wire 字段草案（名称、类型、校验规则）。
3. **主控怎么建模**：订阅需要的 `download_settings`（引用同节点哪个 REALITY 入站）和 `cdn_host`，存在入站上还是单独的表；一致性怎么保证（REALITY 入站改了参数、被删了怎么办）。
4. **反代示例**：nginx 的配置片段，交给 M8 放进 `scripts/proxy/`。
- **交了设计就停下来等我批准**。批准后，我把 wire 改好，你再实现。

## 4. 测试客户端升级
- X1 用的客户端版本偏旧。本单的 e2e 把 Xray、sing-box、mihomo 升到**当前最新稳定版**，版本号写死，并在报告里列出来。
- 升级后 e2e-x1 要重新跑一遍，确认 X1 的 15 个组合在新客户端下仍然通过。
- 对 ENC 和 XHTTP：哪个客户端不支持，就在报告里写明，并对照矩阵核对一遍。

## 5. 测试
- 单元测试（`-race`）：
  - 各组合的校验（合法的、非法的）；
  - `extra` 里带 `downloadSettings` 时拒绝；
  - ENC 密钥对生成格式，并和 Xray 互通（在 e2e 里验证）。
- **`scripts/dev/e2e-x2.sh`**（测试环境有锁）：
  - XHTTP 四种 mode × `none | tls | reality`。`none` 用一个 nginx 容器（`zproxy-x2-nginx`）以 h2c 反代到入站；
  - ENC：tcp 和 xhttp 各一个；
  - 用 Xray 和 mihomo 客户端各连通、5 MB 往返，统计正确；
  - 回归：e2e-x1。

## 6. 交付
分两次交付：
1. 先交 **S1 + 第 1、2、4 部分 + 第 3 部分的设计说明**；
2. 设计批准后，再交 **#12 的实现**。

每次都按 AGENTS.md §4 格式。另外附上：给前端的字段说明（交给 T2）、客户端版本表。
