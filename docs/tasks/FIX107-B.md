# FIX107-B：Codex 复核遗留（非 Snell 部分）

完整审查见 /private/tmp/claude-501/s/111955908587/scratchpad/clean/codex107b.md 的 1.1、1.2 和第三节。请在代码里逐条核实后修复。

工作树：/Volumes/SSD/项目/ZProxy/.wt/w41（分支 fix107b）。不要提交 git。

- **S01**：请求日志的路径脱敏。
  - 在进入 Handler 之前，按当时的配置先确定脱敏前缀（快照）。这样修改后台路径的那个请求不会带出旧前缀。
  - reqid.go 的 panic 路径改用新的脱敏函数。
  - 历史非 API 页面路径（旧前缀下的 SPA 页面）也要替换。
  - 补测试：修改路径的那个请求在日志里不含旧前缀；panic 日志已脱敏。
- **S02**：诊断包 IP 脱敏。
  - 识别紧邻冒号、括号、逗号、等号等符号的 IPv4/IPv6，例如 `dial tcp 1.2.3.4:443: i/o timeout`、`[2001:db8::1]:443`、`addr=2001:db8::1,`。
  - 用真实网络错误文本做表驱动测试，确保诊断 ZIP 中所有条目都不含原始地址。
- **B14**：旧端降级时，「历史本机地址」快照要有标识。节点设置页标明「上次上报于 …（Agent 未上报最新地址）」。
- **N08（B18 遗留）**：日志 broker 按每个订阅者自己请求的行数回放历史。首位订阅者选 200 行，就只收到 200 行。
  - 补测试：首位订阅 200 行，后加入的订阅 600 行和 1000 行，各自收到的行数都要断言。
- **N09**：会话接管后重派发 logs.tail 失败时，关闭对应的 SSE 流并通知前端重连。成功时做边界处理，避免重复回放已看过的日志（例如用代次标记，前端丢弃旧代次的重复内容）。
- **N10**：前端 userAccessEntrySchema 加上可选的 protocol 字段，在用户访问记录的详情或规则命中处显示（例如「协议：BitTorrent」）。旧 Agent 没有这个字段时要兼容。
- **N12**：批量解决按钮按筛选后的未解决总数（filtered_unresolved）显示或隐藏。后端计数查询出错时不能吞掉错误，要返回错误或标记 count_error，前端相应提示。

## 验收
- `scripts/dev/go.sh vet ./...`
- `CGO_ENABLED=1 scripts/dev/go.sh test -race ./internal/master/...`
- web 的 lint、build 和前端单测（node --test）
- `regress.sh ui diag1 log1`（最多 3 个并发，使用隔离镜像标签 zproxy:w41；新工作树先执行 `web.sh install`）

交付：AGENTS.md 格式报告，逐条对应上面的编号。
