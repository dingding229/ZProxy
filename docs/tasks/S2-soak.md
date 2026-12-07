# 任务单 S2：长时间稳定性测试 + 剩余 e2e 迁移槽位

执行会话：后端（318abb29）。

## 一、剩余 e2e 迁移槽位
按 `docs/dev-slots.md` 迁移 `e2e-f2.sh`、`e2e-e2.sh`、`e2e-m6.sh`（这三个现在没有会话在改）。每个迁移后在槽位 1 或 2 上单独跑通一次。
（x1/x2 归 T1/T7，m7 归 T6，m8 归 T5，它们会各自迁移，不要动。）

## 二、长时间稳定性测试（soak）
目的：交付前确认主控和 Agent 长时间运行没有内存、goroutine、文件描述符泄漏。

1. 新增 `scripts/dev/soak.sh`（**不要**用 `e2e-` 前缀，避免被 regress 默认全量带上），支持槽位，参数 `--duration 2h`（默认 2 小时）、`--interval 60s`。
2. 环境：本槽位 master + 1 个 Agent；Agent 上开 Socks5、SS2022、VLESS+REALITY（Xray）、AnyTLS、Hysteria2、Trojan+TLS 各一个入站，一条 TCP 转发，一个 socks5 出站 + 一条分流规则（E2）；3 个用户。
3. 负载（在测试服务器内部，压测客户端用容器）：
   - 每个入站持续有新建短连接（每秒 5–10 个，拉取测试服务器内部的小文件）和 2 条长连接（持续下载，断开后重连）；
   - UDP：Socks5 / Hysteria2 每秒若干 DNS 查询到内部 DNS 容器；
   - 每 10 分钟做一次配置变更（增删一个用户、改一个入站端口），触发热更新；
   - 每 30 分钟重启一次 master 容器（Agent 应自动重连）。
   不要对外网发大流量。
4. 采样（每个 interval）：master 和 agent 的 RSS、goroutine 数（如果有 pprof 或 debug 接口就用；没有的话先查有没有；不要为此改 Go 代码，用 `/proc/<pid>/status` 的 Threads、`ls /proc/<pid>/fd | wc -l` 代替）、fd 数、连接失败率。写成 CSV 到 `.devdata/soak/<时间戳>/samples.csv`。
5. 判定：去掉前 10 分钟预热后，对 RSS、fd、线程数做线性拟合，斜率换算成「每小时增长」写进报告；失败率 > 0.5% 或 fd 每小时增长 > 50 视为可疑，要定位到具体入站（可以按入站单独再跑 20 分钟对比）。
6. 跑一次完整 2 小时，报告里贴出摘要表和关键曲线的数据点（每 10 分钟一行即可）。

## 规则
- 只改 `scripts/dev/soak.sh`（新）、`scripts/dev/soak/*`（新）、上面三个 e2e、`docs/dev-slots.md`。
- 发现泄漏**不要自己改 Go 代码**，定位到文件和可能的原因后写进报告，由 Claude 分派给对应会话。
- soak 期间会长期占一个槽位，用槽位 2，并在 `slots.sh` 的 owner 里能看出是 soak。

## 交付
按 AGENTS.md §4 格式交付。
