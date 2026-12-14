# FIX-LOGHIST：日志历史回放行数（Codex REVIEW107-C 中的 C17、N08、B18）

工作树：w41（已快进到 rel107 8edef1e）。不要提交 git。说明见 /private/tmp/claude-501/s/111955908587/scratchpad/clean/codex107c.md 中的 C17 和 1.2 节的 N08。

- 问题：Agent 的 logtail 按 64 行一块分批发送历史。Broker 只把第一块当作历史，所以选了 200 行，实际可能收到更多。
- 改法：给历史回放加一个完成边界，例如 wire 里新增一个只增不改的字段或标记 `history_done`，旧 Agent 没有这个字段时按超时兜底。首位订阅者和后加入的订阅者，都只收到各自选择的历史行数。
- 测试：用真实的 64 行分块模拟，断言首位订阅 200 行，后加入 600 行、1000 行，每个都只收到对应行数。
- 验收：
  - vet
  - `CGO_ENABLED=1 scripts/dev/go.sh test -race ./internal/master/hub/... ./internal/agent/logtail/...`
  - `regress.sh log1`（使用隔离镜像标签 zproxy:w41）

交付：AGENTS.md 格式报告。继续当前任务直到完成。
