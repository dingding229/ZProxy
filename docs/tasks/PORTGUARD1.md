# PORTGUARD1：节点端口防护（只放行使用中的端口）

计划版本：0.0.18（Agent 0.0.15）。三条线并行：A=Agent，B=主控，C=前端。先读 docs/DESIGN.md、AGENTS.md。

## 1. 目标
每个节点单独开启，默认关闭。开启后，该机器只接受 ZProxy 在用端口、SSH、用户勾选端口的外部新连接，其余丢弃。
**锁死用户的 SSH 是最严重的事故**：任何拿不准的情况一律放行。

## 2. 过滤规则
独立表 `inet zproxy_portguard`，只挂 input（priority filter - 5，policy accept），不碰其他表、系统防火墙、forward。规则顺序：
1. 租约集合无有效成员 → accept（租约 15 分钟、每 5 分钟续，做法同 `nft/iplist.go`；Agent 崩溃后自动失效）。
2. `iifname lo`、Docker 网桥（docker0、br-*、veth*）→ accept。
3. `ct state established,related` → accept；ICMP/ICMPv6 → accept；DHCPv4 回包 udp dport 68、DHCPv6 udp dport 546 → accept。
4. SSH、ZProxy 端口、自定义端口（可限来源 CIDR）→ accept。
5. **只丢弃**：TCP 纯 SYN（`tcp flags & (fin|syn|rst|ack) == syn`）与 `ct state new` 的 UDP；其余协议（GRE、ESP 等）和非 SYN 包一律放行，保证开启瞬间已有连接不断。
- ZProxy 端口 = 全部入站 + 转发 + Snell + ShadowTLS + 诱饵站点监听口。跳跃端口经 prerouting redirect 后 input 看到的是目标端口，但仍应在 e2e 里证明跳跃可用。
- 配置变化**先放行再监听，先停监听再收口**；端口清单由 Agent 本地算，不等主控。更新用单个 nft 事务。
- 与 ipblock/iplist 表互不影响（任一表 drop 都生效）。
- 零停机升级：沿用 Detach/Reattach/ForceDelete 交接；新版失败回滚、降级到不支持版本、正常卸载都必须删表；install/uninstall 脚本补清理。
- 丢弃统计：动态集合按 (协议, 目的端口, 来源 IP) 计数，集合上限 4096、超时 1 小时，v4/v6 各一。

## 3. 防锁死
1. SSH 识别：枚举 /proc/net/tcp{,6} 监听 + 进程（sshd、dropbear、systemd 的 socket 激活），参考 sshd_config（含 Include）中的 Port 与 `SSH_CONNECTION` 类现有 22 口连接；取并集。识别不到 → 拒绝开启并报 `ssh_unknown`，除非下发了 `ssh_ports`（手动填写）。运行中每 60 秒重扫，新端口自动加，已放行的旧 SSH 端口在下次确认前不移除。
2. 待确认：新 revision 且 `confirmed=false` → 应用后进入 pending，截止 `confirm_sec`（120）。到期未确认，Agent 本地恢复上一份已确认配置（没有则关闭），状态 `reverted`。不依赖主控连接；状态与**墙钟截止时间**先落盘（原子写 + fsync）再应用规则；Agent 重启发现 pending 已过期 → 恢复，未过期 → 继续等。系统时间回拨：同时用单调时钟，取先到者；重启后剩余时间大于 confirm_sec 视为过期。
3. 纯放宽（新增自定义端口、关闭）直接生效，不进 pending；放宽与否由 Agent 判断（主控同样计算仅用于提示）。
4. 确认 = 主控以**同一 revision** 再发 `confirmed=true`。Agent 仅当本地 pending 的 revision 相同且未过期时转 active；若该 revision 已 reverted 或本地无记录：
   - reverted / 本机关闭（`off_local`）→ 忽略，原样上报状态；
   - 本地完全无记录（重装）→ 按 pending 处理，等确认。
   已确认且 revision+内容相同 → 幂等。revision 比本地小 → 忽略，`off_local` 只有更大 revision 才能解除。
5. `zproxy-agent -portguard-off`：删表、落盘 `off_local`、通知运行中的 Agent（同机信号或其轮询状态文件 ≤2 秒），不需要主控在线。安装了多个 Agent 用 -config 指定，与现有命令行约定一致。
6. 主控不可达、状态文件损坏、nft 报错 → 一律放行（删表）并上报原因。

## 4. wire 契约（只增；A、B 都按下面原样加到 internal/wire/wire.go）
```go
CapPortGuard = "port.guard.v1" // 支持节点端口防护（PORTGUARD1）

TypePortGuardApply    Type = "port_guard.apply"     // M→A 下发端口防护配置
TypePortGuardReport   Type = "port_guard.report"    // A→M 上报状态与丢弃统计
TypePortGuardScan     Type = "port_guard.scan"      // M→A 扫描对外监听端口（请求，按 Envelope.ID 配对）
TypePortGuardScanResp Type = "port_guard.scan.resp" // A→M

type PortGuardApply struct {
	Revision   int64           `json:"revision"`
	Enabled    bool            `json:"enabled"`
	Confirmed  bool            `json:"confirmed"`
	ConfirmSec int             `json:"confirm_sec,omitempty"` // 默认 120
	Ports      []PortGuardPort `json:"ports,omitempty"`       // 用户自定义放行
	SSHPorts   []int           `json:"ssh_ports,omitempty"`   // 手动填写，与自动识别取并集
}
type PortGuardPort struct {
	Proto string   `json:"proto"`          // tcp | udp
	Port  int      `json:"port"`
	End   int      `json:"end,omitempty"`  // 范围终点
	CIDRs []string `json:"cidrs,omitempty"` // 空 = 任意来源
}
type PortGuardScan struct{}
type PortGuardScanResp struct {
	Available bool              `json:"available"` // nft 与权限就绪
	Reason    string            `json:"reason,omitempty"` // no_nft | no_permission | no_conntrack | ssh_unknown | ...
	SSHPorts  []int             `json:"ssh_ports"`
	Listeners []PortGuardListener `json:"listeners"`
	Error     string            `json:"error,omitempty"`
}
type PortGuardListener struct {
	Proto   string `json:"proto"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"` // 空 = 未知或内核（如 WireGuard）
	Kind    string `json:"kind"`              // zproxy | ssh | master | docker | other
	Uncontrolled bool `json:"uncontrolled,omitempty"` // Docker 映射，走 forward，管不到
}
type PortGuardReport struct {
	Time       int64            `json:"time"`
	Revision   int64            `json:"revision"`
	State      string           `json:"state"` // off | pending | active | reverted | off_local | error
	DeadlineIn int              `json:"deadline_in,omitempty"` // pending 剩余秒数，避免两机时钟差
	ActiveRevision int64        `json:"active_revision"`       // 当前真正生效的已确认版本，0=未生效
	Reason     string           `json:"reason,omitempty"`
	SSHPorts   []int            `json:"ssh_ports,omitempty"`
	Allowed    []PortGuardAllowed `json:"allowed,omitempty"`
	Drops      []PortGuardDrop  `json:"drops,omitempty"` // 增量，最多 100 条
}
type PortGuardAllowed struct {
	Proto  string `json:"proto"`
	Port   int    `json:"port"`
	End    int    `json:"end,omitempty"`
	Source string `json:"source"` // zproxy | ssh | custom
	Label  string `json:"label,omitempty"` // 入站 tag / 转发名
}
type PortGuardDrop struct {
	Proto string `json:"proto"`
	Port  int    `json:"port"`
	IP    string `json:"ip"`
	Count int64  `json:"count"`
	Time  int64  `json:"time"`
}
```
状态变化立即上报；连接建立时上报一次；丢弃统计每 60 秒。

## 5. 主控（B）
- 迁移 `00042_port_guard.sql`：`node_port_guard`（node_id 主键、草稿/当前 config_json、enabled、revision、confirmed_revision、confirmed_config_json、last_state、last_reason、updated_at）与 `node_port_guard_drops`（node_id, proto, port, ip 唯一；count, last_at；每节点保留最近 500）。节点删除级联；纳入备份。恢复旧备份导致 revision 变小：连接时若 Agent 上报 revision 更大，主控把自己的 revision 提到其上（同 IPLIST1 的做法），**不得自动重新收紧**，界面提示需重新开启。
- 连接时：未开启且 Agent 报 off → 不发；有 confirmed 配置 → 发 confirmed=true；未确认的草稿重连后**不自动重发**。
- 主控只有收到 Agent 上报 state=active 且 revision 相符才记 confirmed；pending 超时或 reverted → 草稿作废，界面显示「已自动恢复」。
- REST（管理员会话，写操作进审计）：
  - `GET  /api/nodes/{id}/port-guard` → `{supported, online, config:{enabled,ports,ssh_ports}, revision, status:{state,reason,active_revision,deadline_at,ssh_ports,allowed,reported_at}, drops:[{proto,port,ip,count,last_at,country?,asn?}]}`（drops 取前 20；deadline_at 为主控时钟）
  - `POST /api/nodes/{id}/port-guard/scan` → `{available,reason,ssh_ports,listeners}`；离线/超时 409/504
  - `PUT  /api/nodes/{id}/port-guard` `{enabled,ports,ssh_ports}` → 同 GET。要求 Agent 在线且支持，否则 409；Docker/已 pending 时再次 PUT → 409 `pending`
  - `POST /api/nodes/{id}/port-guard/confirm` `{revision}` → 仅 pending 且 revision 相符；最多等 10 秒 Agent 回报 active，超时 504
  - `POST /api/nodes/{id}/port-guard/rollback` `{revision}`：立即恢复上一份已确认配置（发更大 revision 的旧配置 confirmed=true；这属放宽/恢复，Agent 直接应用）
  - 节点列表/详情带 `port_guard_state` 供徽标使用。
- 校验：端口 1–65535、范围合法、最多 200 条、CIDR 规范化。
- 告警：状态变为 reverted / error / off_local 时走现有通知渠道。

## 6. 前端（C）
节点详情「端口防护」卡片 + 开启向导（Dialog，沿用现有组件；390 宽可用）：
1. 扫描：列表分组（已自动放行：ZProxy、SSH；其他监听端口：默认**全部勾选**，用户取消不要的；Docker 映射：只读 + 说明管不到）。可手加端口/范围/来源 CIDR。`ssh_unknown` 时必须填 SSH 端口并勾选「我确认」。
2. 确认页：列出**将被关闭**的端口（勾选项之外）；提示云安全组需自行设置。
3. 倒计时 120 秒：醒目「请新开一个 SSH 窗口测试能否登录」（已有连接不会断，不能作数）；按钮「能登录，确认保留」/「立即恢复」。关闭弹窗、刷新、换设备打开，详情页顶部仍显示倒计时条。超时显示「已自动恢复」。
4. 卡片：状态徽标、放行端口表（来源、说明）、编辑/关闭、最近被拦截 20 条（可复用 IP 归属地展示）；Agent 过旧/离线/不可用给出原因；写明本机急救命令 `zproxy-agent -portguard-off`。

## 7. 验收
**只能在 `zproxy-` 容器网络里测，绝不在测试宿主机上启用**（e2e 容器不得用 `--network host`，脚本里加断言）。
- A 交付 `scripts/dev/e2e-pg1.sh`（mock 主控）：v4/v6 放行与丢弃、SSH（容器内跑 sshd 或用 nc 冒名不行，须真 sshd/dropbear）不锁、开启瞬间已建长连接不断、Docker 网桥规则单测、未确认自动恢复、断主控也恢复、pending 中 kill -9 重启后按时恢复、崩溃租约失效（可调短）、-portguard-off、零停机升级期间持续探测 0 失败、增删入站/转发自动跟随且无空窗、跳跃端口可用、状态文件损坏放行。
- B 交付 `scripts/dev/e2e-pg2.sh`（真实主控 + mock Agent 或单测覆盖全部状态机、恢复备份、重连）。
- C：lint/build + UI 冒烟（可先 mock，联调时改真后端）。
- 各线 `-race` 通过。不提交 git；交付报告按 AGENTS.md 格式，以「## 完成情况」开头。
