# Forward-Go 合并方案

来源：`github.com/dingding229/Forward-Go`（用户自己的项目，v3.0.0）。一个面板管理多台节点上的 TCP / UDP 端口转发。

## 1. 决策（用户已确认，2026-12-06）
- **转发内核**：用 Go 重写进 ZProxy Agent，不沿用 Forward-Go 的 fwd-core（改名的 realm v2.9.6，Rust）。节点上仍然只有一个 Agent 程序。
  - realm 的 `listen_transport` / `remote_transport`（ws / tls 隧道）这次不做。
- **一起合并的功能**：
  - 端口转发规则：多目标、负载均衡、健康检查、故障转移、流量统计；
  - 规则连接日志；
  - Agent 一键升级（签名校验 + 失败回滚，升级时转发不中断）；
  - 自动备份与恢复；
  - IP 归属地。
- **不合并**：Forward-Go 自己的账号体系、注册密钥、面板自更新、Vue 前端。UI 按 ZProxy 的 Atlas 设计用 React 重做。

## 2. 映射

| Forward-Go | ZProxy |
|---|---|
| `rules` 表：remote + extra_remotes + balance 串 + failover 开关 | `forwards` 表 + `wire.ForwardSpec`：`targets[{addr, weight}]`；`balance` 取值 `failover`、`roundrobin`、`iphash` |
| `proto.Sync` 下发规则 | `wire.ConfigApply.Forwards`，与入站一起整体下发 |
| `proto.Traffic` / `traffic_hourly`（按规则） | `wire.TrafficReport.Forwards`，入新表 `forward_traffic_hourly` |
| `proto.Health` | `wire.Heartbeat.ForwardHealth` |
| `proto.ConnEvent` / `conn_logs` | `wire.TrafficReport.ConnEvents`，入新表 `forward_conn_logs` |
| 规则状态 / 错误 | `ConfigResult.Errors`（Tag = `fwd-<id>`） |
| `agent/upgrade.go` + `seal`（签名） | F2：扩展现有的 `wire.Upgrade` |
| `panel/backup*.go` | F3 |
| `ipgeo`（ip2region / MaxMind） | F4 |

## 3. 任务拆分

| 编号 | 内容 | 执行 | 依赖 |
|---|---|---|---|
| F1 | 转发内核（Agent）+ 主控 API、存储、统计、连接日志 | 新的 agy 会话 T4 | 无（契约已定稿） |
| F1-UI | 转发规则页面：列表、表单、详情（流量曲线、目标健康、连接日志）。先出静态原型交给 Claude 审（`docs/tasks/F1-UI-forwards.md`） | T2 | F1 的 API |
| F1b | 中转入口：转发与入站一体化（`docs/design/extensions.md` §2，`docs/tasks/F1b-relay-entries.md`） | T4（F1 之后） | F1 |
| F2 | Agent 一键升级：ed25519 签名清单、下载校验、原子替换、失败回滚，升级期间转发不中断 | 待定 | F1、M8 安装脚本 |
| F3 | 自动备份与恢复：`VACUUM INTO`、保留份数、下载、上传恢复（`docs/tasks/F3-backup.md`） | T5 | 无 |
| F4 | IP 归属地：连接日志、在线 IP、节点 IP 旁显示归属地，数据库可更新 | 待定 | F1 |

F2、F4 等 F1 交付后再写任务单。

## 4. 端口空间
转发规则与代理入站共用节点端口：
- 同一节点、同一 network（tcp / udp）下，转发端口不得与以下任何一项冲突：
  - 入站端口（按入站实际使用的 tcp / udp）；
  - 端口范围（ss2022 chacha20、snell 的 `user_ports` 范围）；
  - Hysteria2 端口跳跃范围；
  - 其他转发规则。
- 由一个统一的「节点端口占用」查询完成。F1 建立它，A1、H1、M6 之后改为调用它。
