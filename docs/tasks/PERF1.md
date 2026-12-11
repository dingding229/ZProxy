# PERF1：主控与 Agent 的 CPU、内存占用降到尽可能低

工作目录 `.wt/w10`（分支 perf1，基于 int19）。只在测试服务器 `zproxy-` 容器里编译/测试；不提交；不改 wire/core 契约文件。
原则：**先测量再改，每项改动必须有前后数字**；没有可测收益的不改；不得牺牲正确性、断流/限速/计费精度、安全性，吞吐不得下降超过 3%。

## 0 基线（先做，写入 docs/tasks/PERF1-report.md）
新增 `scripts/dev/bench-perf1.sh`，用 pprof（heap/allocs/cpu/goroutine）和 cgroup/RSS 采集，改前改后用同一脚本、同一负载，每组跑 3 次取中位数：
- Agent：空载；1000 条静默 TCP；200 个 UDP 会话；单流/32 流满速（socks5、ss2022、vless-reality、hysteria2、anytls）；断开所有连接 5 分钟后的 RSS（看内存是否还回去）。
- 主控：空载；20 个模拟节点 + 500 用户持续上报；打开节点/流量/日志页的查询；生成订阅。
pprof 只允许用测试构建或仅监听 127.0.0.1 且默认关闭的开关，**不得在正式构建中默认暴露**。
列出 CPU、内存各前 10 项，再决定改什么。

## 1 已知的内存浪费（核实后优化）
1. 每条 TCP 中继整个生命周期占 2×32KB（`router/tcp.go copyDirection`），静默连接也占 → 原始 TCP 等到可读再从池取缓冲（SyscallConn），其余用自适应缓冲（4KB 起，读满再升到 32KB，长期小包则降回）。
2. 每个 UDP 会话 2×64KB（`router/udp.go`），socks5 UDP 每包再分配约 64KB，转发 UDP 同查 → 等可读再取池缓冲；不得截断大包。
3. `sync.Pool` 不得放入超大缓冲长期滞留；检查各 map（udpNAT、DNS 缓存、recentIPs、限速表、在线 IP、日志尾随、历史快照、订阅/限流表）都有上限和过期清理。
4. 每连接的额外 goroutine（TCP 中继 4 个、anytls、空闲看门狗）能合并就合并，用 time.AfterFunc 代替常驻 goroutine。
5. SQLite：4 连接 × 16MB 页缓存，评估减为 2 连接 × 4MB 左右（必须跑并发测试证明写入不变慢、不出 busy）；空闲时 wal_checkpoint、`PRAGMA shrink_memory`、`mmap_size` 按测量结果决定。
6. Go 运行时：默认按容器/机器内存设软上限（`debug.SetMemoryLimit`，用户设了 GOMEMLIMIT 则尊重），GOGC 按测量取值；大操作（备份、geodata 编译、IP 列表编译、升级包下载）后主动 FreeOSMemory，且流式处理、不整块读入。
   小内存机器（256MB/512MB VPS）必须可用，软上限不得导致 GC 打满 CPU。
7. 未使用的功能不加载：geodata/IP 列表/ipgeo 按需加载，未启用的协议不建实例。ipgeo 数据库用 mmap 或按需读。

## 2 已知的 CPU 浪费
1. 空载唤醒：agent 200ms/500ms/1s 的 ticker（stats 1s、portguard 1s、snell supervise 500ms、logtail、upgrade）空闲时应停掉或事件驱动；功能没启用就不起 goroutine。目标：空载 CPU ≤ 0.1%。
2. `tracker` 用全局一把锁 + `fmt.Sprintf` 生成 ID + 每连接字符串化地址 → 分片锁、strconv、懒生成字符串。
3. 每包/每块多次更新统计（stats、entry、outCounter 各一次 map 查找）→ 连接建立时取好 *atomic 计数器，热路径只做 atomic Add。
4. 限速 WaitN 每次 NewTimer；未限速时必须零开销。
5. 主控上报处理：逐条 SQL → 单事务批量 + 预编译语句；没变化不写库、不推送；定时任务（套餐评估、告警、状态页、在线统计）避免每次全表扫，用 EXPLAIN QUERY PLAN 查缺索引（新迁移文件编号从 00045 起）。
6. 在线 IP、状态页、SSE 日志流：没人看就不计算不推送；JSON 只编码一次。
7. 子进程调用（nft、ss、conntrack、snell）：合并批量，轮询降频；/proc 扫描只扫需要的 inode。
8. 前端：不可见标签页停止轮询；列表虚拟化/分页；大页面按路由拆包，首屏 JS 体积给出前后对比。

## 3 依赖其它任务的部分
`.wt/w8` 的 AUDIT2 正在改 router/tcp.go、router/udp.go、tracker、anytls、accept 循环；`.wt/w7` 的 AUDIT1 在改 agent/manager、snell、nft、plans。
你**先做基线和不冲突的部分**（主控、SQLite、stats、ticker、前端、运行时设置），涉及上述文件的优化先写方案和数字，等规划者通知合并后再做。

## 验证
vet、`-race ./...`、x1 协议矩阵、限速/计费/断流/平滑升级相关 e2e 全过；报告里给出改前改后对照表（空载、负载、峰值、断开后）。
