# 任务单 SNC1：Snell 入站在「实时连接」中可见

## 背景

线上 v0.0.6：节点上只有一个 Snell 入站，用户正在使用，「实时连接」页始终为空。

原因：实时连接来自 Agent 内核的 Tracker（`conn.list` → `ConnListResp`），而 Snell 由官方 `snell-server` 子进程承载（每个 Snell 入站 × 用户一个端口一个进程），连接完全不经过 Tracker。流量统计走 nftables 按端口计数，所以流量有、连接没有。

## 目标

`conn.list` 的响应中包含 Snell 连接，「实时连接」页能看到、按用户/节点筛选，并能断开。

## 约束

- **不改 `internal/wire/`**，复用 `ConnInfo`。
- 只用标准库和 `golang.org/x/sys`（若需要 netlink，确认 go.mod 已间接依赖 `golang.org/x/sys`；如需新增直接依赖，在报告说明）。优先使用 netlink `NETLINK_SOCK_DIAG`（`inet_diag`），不可用时退回读取 `/proc/net/tcp{,6}`、`/proc/net/udp{,6}`。
- Linux 专用实现放 `_linux.go`，其它平台返回空列表。
- 涉及 Agent 改动，本版需要发 Agent 新版本。

## 1. Agent（T3）

### 1.1 枚举
- Snell 管理器已知 `端口 → (入站 tag, 用户 ID)`。收到 `conn.list` 时，在现有 Tracker 结果之外追加 Snell 连接：
  - 枚举本机 **本地端口属于 Snell 用户端口** 的 TCP `ESTABLISHED` socket（IPv4 + IPv6）；同时枚举这些端口上的 UDP socket（有对端地址的）作为 `udp` 条目（Snell v5 QUIC/UDP 模式）。
  - `ConnInfo`：
    - `ID`：稳定且可用于断开，如 `snell-<proto>-<local port>-<remote ip>-<remote port>`；
    - `UserID` / `InboundTag`：来自端口映射；
    - `Network`：`tcp` / `udp`；
    - `Source`：客户端 `ip:port`；
    - `Destination`：snell-server 不提供目标地址，填空字符串；
    - `Start`：首次被 Agent 观察到的时间（Agent 内存中按 ID 缓存首见时间，连接消失后清理；Agent 重启后从重启时刻算起，报告里说明）；
    - `Up` / `Down`：若 `inet_diag` 能取到 `tcp_info`（`bytes_received` / `bytes_acked`），按客户端视角填写（客户端→服务端为 Up）；取不到则为 0。
  - 遵守 `ConnList.UserID` 过滤。
- 性能：单次枚举在数千连接时应在几十毫秒内完成；不得常驻轮询，只在 `conn.list` 时枚举（首见时间缓存可在枚举时更新）。

### 1.2 断开
- `conn.kill` 的 `IDs` 中出现 Snell ID：TCP 用 `SOCK_DESTROY`（`inet_diag` 销毁请求）断开；内核不支持（`EOPNOTSUPP` 等）时退回为重启该用户的 `snell-server` 进程（会断开该用户在该入站上的全部连接），日志记录退回原因。
- `conn.kill` 的 `UserID`：除 Tracker 外，重启该用户的全部 snell-server 进程。
- 重启进程要复用现有守护逻辑，不得导致端口长时间不可用（重启后立即监听）。

### 1.3 测试
- 单测：端口映射过滤、`/proc/net/tcp` 解析（含 IPv6、IPv4-mapped）、ID 生成与解析、首见时间缓存清理、UserID 过滤。
- e2e：扩展 `scripts/dev/e2e-m6.sh`（或新建 `e2e-snc1.sh` 并纳入 `regress.sh`）：
  1. 建 Snell v5、v6 入站，客户端建立一条长连接（例如持续下载）；
  2. `GET` 主控实时连接接口，断言出现该用户、该入站的 tcp 条目，`source` 为客户端地址；
  3. 调用断开接口断开该条目，客户端连接中断，再次查询条目消失，新连接仍可建立；
  4. 按用户断开同样生效。

## 2. 主控 / 前端（T2）

- 「实时连接」页：`destination` 为空时显示「—」，悬停提示「Snell 由官方 snell-server 承载，无法获取目标地址」；断开确认文案在目标为空时不要出现空括号。
- 若有「协议」列或筛选，Snell 条目应能正确显示协议（从入站 tag 关联入站协议）。
- 更新 `smoke.mjs`：如种子环境不便造真实 Snell 连接，至少对空目标渲染做单元级或 mock 断言（选一种并说明）。

## 交付

各自按 AGENTS.md 格式报告；不得 commit。T3 报告需说明：`SOCK_DESTROY` 在测试服务器内核上是否可用、tcp_info 字节数是否可取。
