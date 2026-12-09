# 任务单 NF3：按用户审计访问网站（含 Snell）

前置：NF1、NF2 完成。本任务改 Agent，随 v0.0.8 发布 Agent `0.0.6`。

## 背景

现状：入站可开「访问日志」，Agent 本地按天写 JSONL（`internal/agent/accesslog`，默认保留 7 天），只能在节点日志面板里看原始滚动输出；没有按用户汇总；Snell（外部 snell-server 进程）完全没有目标地址。

## 阶段 0：Snell 技术验证（T3，先做，结论写进报告再进入阶段 1）

在测试服务器 `zproxy-` 容器内验证并记录：
1. 当前内置 snell-server 版本是否支持配置项 `dns = <ip>[:port]`（及其确切语法），配置后其解析请求是否全部发往该地址。
2. 每个 Snell 用户进程放入独立 cgroup v2（如 `/sys/fs/cgroup/zproxy-snell/<tag>-u<id>`）后，能否用 nftables `socket cgroupv2` 匹配其**外连**并通过 conntrack 事件（NETLINK_NETFILTER，`NFNLGRP_CONNTRACK_NEW/DESTROY`）或 nft `log`/`counter` 拿到 `目标 IP:端口 + 字节数 + 时长`。若 cgroup 不可用，评估替代：每用户独立 uid（`meta skuid`）。
3. 1000 条/秒新建外连时 Agent CPU 与内存开销。

任一项不可行：报告给出替代方案和取舍，**不要自行降级实现**，等 Claude 决定。

## 阶段 1：Agent（T3）

### 1.1 Snell 访问记录（访问日志开关开启的 Snell 入站才生效）
- 每个用户进程独立 cgroup（或 uid），Agent 订阅 conntrack 事件，记录该进程的外连：目标 IP:端口、协议、开始时间、时长、上下行字节（conntrack 计数需开 `nf_conntrack_acct`，不可开启时字节填 0 并在报告说明）。
- 每个用户进程配置 `dns` 指向 Agent 监听的本地 DNS 转发端口（每用户一个端口，或一个端口按源端口/cgroup 区分，择优）；转发到节点原 DNS（读 `/etc/resolv.conf`），记录 `域名 → A/AAAA 结果`，按用户维护「IP → 最近域名」映射（TTL 内有效，上限条目数防内存膨胀）。
- 外连记录的 `Destination` 优先填 `域名:端口`，无映射时填 `IP:端口`；新增字段 `DestIP`（始终为 IP）。
- 写入现有 accesslog（同一 JSONL 格式，`Inbound` 为 Snell tag），保留天数沿用配置。
- DNS 转发故障时不能影响用户上网：转发失败直接返回 SERVFAIL 让 snell-server 重试；Agent 重启期间 snell-server 的 DNS 不可用时间应 < 2 秒（或用 fallback DNS，报告说明）。

### 1.2 其他协议
- 内核 Tracker 的访问日志：目标为 IP 时，若嗅探到 TLS SNI / HTTP Host，填 `域名:端口`，并同样写 `DestIP`。

### 1.3 查询
- 新 RPC（**允许新增 wire 消息**，只增不改：`accesslog.query` 请求/响应）：参数 `user_id`、`from`、`to`、`keyword`（域名/IP 子串）、`group_by`（`none`|`domain`）、`limit`、`cursor`。Agent 在本地 JSONL 上流式扫描聚合，单次最多返回 1000 行；`group_by=domain` 返回 `{domain, count, up, down, first, last}`（域名取注册域，如 `www.google.com` → `google.com`，用 `golang.org/x/net/publicsuffix`，若需新增依赖在报告说明）。
- 扫描上限：单次最多读 200 MB 或 5 秒，超出返回已有结果并标记 `truncated`。

## 阶段 2：主控（T3）

- `GET /api/users/{id}/access?from=&to=&node_id=&keyword=&group_by=domain|none&limit=&cursor=`：并发向相关节点（该用户可用入站所在节点）查询并合并排序；部分节点离线时返回 `partial_nodes`。
- `GET /api/users/{id}/access/export.csv`：同参数导出明细。
- 设置：访问日志保留天数（1–90，默认 7）下发到 Agent（现有 `AccessLogKeepDays`）。
- 审计日志：管理员查询/导出用户访问记录写入审计日志（谁、何时、查了哪个用户）。
- `docs/API.md` 更新。

## 阶段 3：前端（T2）

- 用户详情新增「访问记录」页签：
  - 默认「按域名」视图：域名、次数、上下行、首次/最近访问；点击展开该域名的明细连接。
  - 「明细」视图：时间、节点、入站（name）、来源、目标（域名:端口，tooltip 显示 IP）、协议、流量、时长。
  - 筛选：时间段（1 小时 / 24 小时 / 7 天 / 自定义）、节点、关键词；导出 CSV。
  - 节点离线提示；未开启访问日志的入站给出提示和跳转开启。
- 入站表单「访问日志」开关说明更新（Snell 也支持，记录目标域名/IP）。
- 设置页增加访问日志保留天数。
- smoke：访问记录页签（mock 接口）两种视图、筛选、导出按钮；td 不溢出。

## 测试与验收

- 单元测试：DNS 映射（TTL、上限、并发 -race）、conntrack 事件解析、注册域聚合、查询分页/截断、主控合并与 partial。
- 新增 `scripts/dev/e2e-nf3.sh`：Snell 入站开启访问日志，客户端经 Snell 访问测试服务器上 `zproxy-` 前缀的 HTTP/HTTPS 测试目标（用域名，需在容器内 DNS 可解析），`/api/users/{id}/access?group_by=domain` 中出现该域名及正确的字节量级；其他协议（VLESS 或 SS2022）同样断言。
- `go vet`、`go test -race`（含非 root）通过；`regress.sh` 全量通过，新增 nf3。
- 交付报告按 AGENTS.md 格式。
