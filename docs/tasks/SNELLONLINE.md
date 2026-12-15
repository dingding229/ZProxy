# SNELLONLINE：Snell 连接没有计入在线用户与连接数

工作区：/Volumes/SSD/项目/ZProxy/.wt/w54（分支 snellonline，基于 main 1.0.10）。只动这个目录。

## 现象
用户有 45 条 Snell 实时连接，用户详情页也列得出来，但概览「在线用户 0/1」、用户列表「离线」、节点列表连接数 0。

## 原因（已读代码确认）
`internal/agent/client/client.go` 的 onlineUsers() 与 `client/session.go` 心跳里的 ProxyConns 只统计 manager.Tracker()，Snell 连接由 snell 进程持有，不经过 Tracker（实时连接页走的是 ListSnellConns）。

## 要求
1. 在线用户上报（Conns、IPs）和心跳 ProxyConns 合并 Snell（含 ShadowTLS 前置）的连接；同一用户跨协议合并，IP 去重，归一化 IPv4-mapped。不得与 Tracker 重复计数。
2. 采样成本可控：Snell 连接列表来自系统套接字扫描，请量一下 1000 条连接时的耗时；心跳与上报应共用短时缓存（例如 5 秒），失败时沿用上次结果并限制使用时长，不能阻塞心跳或流量上报。
3. 连接时长：当前 firstSeen 只在有人查询列表时才记录，导致「时长」是首次被查看的时间。周期采样后应接近真实建立时间，请一并验证。
4. 在线 IP 上限：`manager/v9b_online_ip.go` 与主控端策略依赖在线上报。Snell 计入后，设了在线 IP 上限的用户会真正受到限制，请确认：
   - 上限为 0（不限）时行为完全不变；
   - 经 ZProxy 自己的转发节点进来的连接，来源 IP 是转发节点而不是用户设备，不能把转发节点 IP 当成用户设备计入上限或被拦截。查清现有协议怎么处理这一点，保持一致。
5. 流量上报、设备数、门户页等其他使用在线数据的地方逐个检查并列在报告里。
6. 旧 Agent（1.0.3 及以下）与新主控、新 Agent 与旧主控都要兼容；不改 internal/wire 结构。
7. 测试：单元测试（合并、去重、缓存、失败回退）+ `-race`；e2e：真实 Snell 客户端建立连接后，主控 /api/users 的 online=true、节点连接数大于 0，断开后在超时内恢复离线；在线 IP 上限的 Snell 用例（不限、达到上限、经转发）。优先扩展现有 snell 相关回归脚本。
8. CHANGELOG「## [Unreleased]」→「### 修复」加一条，注明需要 Agent 1.0.4。不改版本号。

验收：go.sh vet/build、相关包 -race、相关 e2e 套件全部通过。不要提交 git，不改 wire/core/00001_init.sql，测试服务器只用 zproxy- 前缀资源，遵守 AGENTS.md 并按其格式交付报告。其他会话同时在用测试服务器，负载较高属正常。
