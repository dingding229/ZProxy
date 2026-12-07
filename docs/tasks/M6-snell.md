# 任务单 M6：Snell（子进程托管 + nftables 计数）

> **2026-12-07 修订（以本段为准，与下文冲突时按这里执行）**：执行会话改为 T3（H1 的作者）。
> - **不改 wire.go**：`SnellSettings` 已含 `Version`、`Obfs`、`IPv6`、`Mode`、`PortRangeStart/End`。下文「允许新增字段」作废。
> - **端口**：用 A1 的通用 `user_ports` 机制（迁移 00004，`snell_ports` 已并入），不再用 `snell_ports` 表。范围耗尽返回 409 `port_range_exhausted`（不是 `snell_port_exhausted`）。冲突检查用 F1 的 `store.NodePortUsage`。前端已经按 `user_ports: [{user_id, user_name, port}]` 实现。A1 正在做最后的回归，代码已经在仓库里；如果发现 A1 的接口和这里描述的不一致，以仓库里的实际代码为准，并在报告里说明。
> - **nft**：直接用 H1 的 `internal/agent/nft`：`manager.NFT()`、`EnsurePortCounters`、`ReadPortCounters`、`DeletePortCounters`。注意 `Close` 会删除整张表，Snell 的计数器在 Agent 重启后重建，按「计数器被重置不得产生负数或重复计数」处理。
> - **版本**：v4、v5 用 v5 的 snell-server，v6 用 v6 的。两个二进制都要下载并校验 sha256，Agent 配置里有 `snell_server_v5_path` 和 `snell_server_v6_path`。e2e 用 mihomo v1.19.34 或更新版本自动化 v6，v4/v5 按它支持的情况来。
> - **中转**：Snell 是端口范围类入站，F1b 已禁止为它创建中转入口，本任务不用处理。
> - **回归**：按 `docs/ROADMAP.md` §4 的规则，只跑 e2e-m6、e2e-a1、e2e-h1（共用 nft 和端口分配）。


> 更新（R1 调研结论，见 docs/design/client-matrix.md）：snell-server v6.0.0 已发布，新增 `mode = default | unshaped | unsafe-raw`，**v6 不兼容 v4/v5 客户端**（v5 兼容 v4）；mihomo v1.19.34+ 支持 v6，e2e 用它自动化。端口分配复用 A1 的通用端口范围机制，nftables 复用 H1 的 `internal/agent/nft` 管理器；契约已含 `SnellSettings.Mode`、`PortRangeStart/End`，不需要再改 wire。由于新旧版本互不兼容，一个 Snell 入站只能选一个版本：版本决定 Agent 拉起哪个版本的 snell-server（v4/v5 用 v5 的二进制，v6 用 v6 的二进制，两个都要下载并校验）。

前置：M5 已验收。本任务只动后端和 `scripts/dev/`、`deploy/dev/`，**不要改 `web/`**。设计依据：`docs/DESIGN.md` §3.3。

## 1. 背景与约束

- Snell 只有官方闭源的 `snell-server`，**不支持多用户**：每个 (Snell 入站, 用户) 一个端口、一个 PSK、一个进程。
- 用户 PSK 用 `users.snell_psk`；端口分配记录在已有的 `snell_ports` 表（契约里已有，`wire.UserCred.Port` / `PSK` 也已有）。
- 流量统计：Agent 用 nftables 按端口计数（`table inet zproxy`），定时读取增量，按 (用户, 入站) 计入现有的 traffic.report。
- 在线连接、断开连接对 Snell **不支持**（我们看不到进程内部的连接）：`conn.list` 不返回 Snell 连接；对 Snell 用户的断开请求忽略并在日志里说明。重置凭据 / 停用用户 = 重启或停止该用户的进程，这会断开其所有连接。

## 2. 主控

- 入站 API 放开 `snell`。`wire.SnellSettings`：`version` 允许 4、5、6（**用户明确要求支持 v6**；默认 6），`obfs` 为 `off|http|tls`，`ipv6` 布尔。
- Snell 入站不使用 `inbounds.port`（为 0），改为**端口范围**：在 settings 里增加 `port_range_start`、`port_range_end`（这是对 `wire.SnellSettings` 的新增字段，**本任务允许新增这两个字段**，不改其他契约）。范围合法（1024–65535，start ≤ end，容量 ≥ 该入站的用户数），与同节点其他入站的端口和其他 Snell 范围不冲突。
- 用户加入入站（全部用户或指定用户的变化、新建用户、删除用户）时，在 `snell_ports` 里分配 / 回收端口：分配稳定（已分配的用户端口不变），范围用完时返回 409 `snell_port_exhausted`。所有改动都走现有 `applyChange` 下发。
- 入站详情返回每个用户的端口（`snell_ports: [{user_id, user_name, port}]`），前端要用来生成配置。
- 单元测试：分配稳定性、回收、范围冲突、耗尽。

## 3. Agent

- `internal/agent/snell`（或 `internal/core/proto/snell` 作为一种特殊入站，二选一并说明理由）：
  - 二进制路径来自 Agent 配置 `snell_server_path`（默认 `/usr/local/bin/snell-server`）。不存在时，Snell 入站报错进入 config.result，不影响其他入站。
  - 每个用户生成独立的配置文件（`listen`、`psk`、`obfs`、`ipv6`，按 snell-server 的配置格式），放在 Agent 数据目录下，权限 0600。
  - 进程守护：异常退出后指数退避重启（1s 起，最长 60s），连续失败记日志；Agent 退出时优雅停止所有子进程（SIGTERM，5 秒后 SIGKILL），不留孤儿进程（用进程组）。
  - 差异更新：只启动 / 停止 / 重启发生变化的用户进程，其他用户不受影响。
  - 子进程的 stdout/stderr 按行写入 Agent 日志（加 inbound 和 user 字段，不要打印 PSK）。
- nftables 计数：
  - 只在 `table inet zproxy` 内操作，**不得触碰其他表和规则**；Agent 启动时创建，退出时可保留（下次启动时接管）。
  - 每个端口两个计数器（入方向、出方向；TCP 和 UDP 都要算），用 `nft -j list counters`（或 netlink 库，需要新依赖时先说明）读取，算增量。计数器被重置或规则重建时不得产生负数或重复计数。
  - 上行 / 下行的定义与其他协议一致（客户端→服务端为 up）。
  - 没有 nft 或没有权限时：Snell 仍然能用，但流量不统计，在 config.result 和日志里明确报告。
- 单元测试：配置生成、差异更新、退避逻辑、计数增量（用假的 nft 输出）。

## 4. 测试环境和 e2e

- **先确认 v6**：查官方发布页（Surge 的 Snell 文档 / release notes），确认 v6 的 snell-server 下载地址、配置格式和与 v4/v5 的差异（例如新增的配置项），在报告里写明。Agent 只需要一个 snell-server 二进制（取支持 v6 的最新版），`version` 字段影响写入配置的版本相关选项以及订阅生成；如果新版服务端不再兼容旧版本客户端，在报告里说明并建议如何处理。
- 测试容器需要 `snell-server`：在 `deploy/dev/` 里从官方地址下载（版本写死，下载后校验 sha256，校验值写在脚本里），只在 `zproxy-` 前缀的容器内使用。Agent 容器需要 `NET_ADMIN` 能力来操作 nftables（只在 dev compose 中加）。**不得在宿主机上安装 nft 规则。**
- `scripts/dev/e2e-m6.sh`：
  - 客户端：先调研并在报告里写明哪个开源客户端能连 snell v4/v5/v6（例如 mihomo 支持的 snell 版本、新版服务端是否兼容旧版客户端）。能自动化的就自动化：两个用户、TCP 下载 5,000,000 字节、流量比值 1.0–1.10（nftables 计的是包含 IP/TCP 头的字节，比值上限放宽到 1.10，报告里写实际值）。
  - 如果没有任何开源客户端能连 v4/v5/v6：e2e 只验证进程管理、端口分配、nftables 计数（用 curl 直接向端口发数据，验证计数器增长），并在报告里写清楚，**Surge 实测由用户手动完成**，给出 Surge 的配置片段（PSK 用 `***`）。
  - 重置凭据后该用户进程以新 PSK 重启、其他用户进程 PID 不变；停用用户后其进程停止、端口不再监听；删除入站后所有进程停止、nft 规则清理。
  - Agent 重启后：进程全部恢复，计数不重复。
  - e2e-m1 到 e2e-m5 仍然全部通过。

## 5. 交付
按 AGENTS.md §4 格式交付，另附：snell-server 版本与 sha256、客户端兼容性调研结论、nftables 规则示例（`nft list table inet zproxy` 的输出）、wire.go 改动。
