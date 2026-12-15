# FWDHOP：链式转发下一跳按上一跳的入口 IP 连接（1.0.10）

工作区：/Volumes/SSD/项目/ZProxy/.wt/w45（分支 fwdhop，基于 main 8e7a5b6）。远程目录 /root/docker/ZProxy/.wt/w45，首次请先 `scripts/dev/web.sh install`。

## 问题
多跳转发 A → B → 落地。B 的转发把「入口 IP（listen）」设成 B 上某个具体 IP（例如 B 有两个公网 IP，listen=IP1，send_through=IP2）。
A 的转发目标由主控自动推导，现在用 `store.RelayTargetHostPort(B节点, port, public_port)`，只看节点的 relay_address / address，完全不看 B 转发的 listen。
结果：A 连到 B 节点地址（可能是 IP2），而 B 只监听 IP1 → 连不上。另外修改 B 转发的 listen 时，A 的 targets 也不会级联更新（`relay_chain_cascade.go` 只在 relay 目标变化时调用 `syncDownstreamForwardsTx`）。

## 要求
1. 新增纯函数（放 internal/master/store/relay.go）：`RelayForwardTargetHostPort(n Node, f Forward) (string, int)`：
   - 若 `f.Listen` 是具体的单播 IP（不是空、`::`、`0.0.0.0`、`[::]`），且不是私网/回环/链路本地地址 → 返回 (该 IP, f.Port)；
   - 否则回落到现有 `RelayTargetHostPort(n, f.Port, f.PublicPort)`。
   - 私网 listen（如 10.x 在 NAT 后）继续走 relay_address/address，不变。
2. 所有「下游转发指向上游转发」的地方都改用新函数：
   - store/relay_chain.go:399、store/relay_chain_cascade.go:36 与 :270、configbuild/configbuild.go:259（ch.UpstreamForward）。
   - 指向落地入站的调用（configbuild.go:265、:524、relay.go:144）不改。
3. 级联：更新某条转发时，只要 listen、port、public_port 任一变化（或 relay 目标变化，保持原逻辑），都要调用 `syncDownstreamForwardsTx` 更新下游 targets，并让下游节点重新下发配置（参照现有 affectedDownstream 的处理）。
4. 已存在的数据：主控启动或下发时，下游 targets 要与新规则一致。确认 configbuild 下发时是按上游实时推导（:259），若是则存量无需迁移；若 store 里 targets 字段也被 UI 展示，请在 1.0.10 启动时做一次幂等重算（或在报告中说明无需）。
5. 前端：转发列表/链路显示的下一跳地址应与新规则一致（若前端自行拼地址，需同步；若用后端返回的 targets 则不用改）。在编辑转发表单的入口 IP 下方加一行说明：「多跳转发时，上一跳会连接这里选的入口 IP」（仅当选了具体 IP 时显示）。
6. 测试：
   - store 单测：listen 为公网具体 IP / `::` / 私网 IP / IPv6 具体 IP 四种情况的 RelayForwardTargetHostPort；
   - 更新上游 listen 后下游 targets 级联更新的单测；
   - configbuild 单测：链式下发时下游 target 用上游 listen IP。
   - 扩展 e2e-fwdip1.sh（或新建 e2e-fwdhop1.sh 并注册到 regress）：中间节点双 IP，listen=IP1、send_through=IP2，首跳流量能通、落地看到源地址 IP2。
7. CHANGELOG：在 `## [Unreleased]` 下「### 修复」写一条：多跳转发的上一跳改为连接下一跳转发选定的入口 IP，修改入口 IP 后上一跳自动更新。不要写版本号、不要改 package.json。

## 验收（都通过脚本在测试服务器上跑）
- `scripts/dev/go.sh vet ./...`、`CGO_ENABLED=1 scripts/dev/go.sh test -race ./...`、`scripts/dev/go.sh build ./...`
- 前端 `node --test tests/*.test.mjs`、`scripts/dev/web.sh run build`、lint
- 新/改的 e2e 套件单独跑通

不要提交 git；不要改 00001_init.sql 和契约文件（wire/core）——本任务不需要改 wire。按 AGENTS.md 格式交付报告。
