# 任务单 Q2：Q1 安全问题修复复核（只读）

执行会话：T5。

## 背景
`docs/review/Q1-findings.md` 的 1 高、9 中、7 低、2 待确认已分派给多个会话修复：
- T3：Q1a；
- T7：H-1、M-5、M-8、M-4 的 geodata 部分；
- T6：L-4、Q-1；
- T5：L-3、L-5、Q-2；
- T4：M-7；
- xray-core 升级：M-9、L-7。

交付前需要一次独立复核。

## 要做的
1. 对 Q1 的每一条：
   - 读当前代码，确认修复确实存在且有效；
   - 能用请求或单测复现的，按原报告里的「怎么触发」实际复现一次，确认已经不能触发；
   - 状态记为「已修复 / 部分修复 / 未修复 / 不适用」，并附上证据（文件:行、命令输出）。
2. 重新跑：
   - `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./...`；
   - `scripts/dev/go.sh vet ./...`；
   - `govulncheck`：用容器里的 `go run golang.org/x/vuln/cmd/govulncheck@latest ./...`，不要加进 go.mod。
3. 本批新增代码的快速安全过一遍，重点看：
   - E2：WARP 私钥加密存储与脱敏、`/dl/geodata` 路径穿越、`outbound.test` 的 URL 有没有 SSRF 风险（管理员才能调，记录即可）；
   - M7：订阅令牌比较；
   - M8：SSE 日志接口鉴权、日志脱敏；
   - F2/REL1：签名校验、下载重定向；
   - X2b：fallback dest 是否只允许 loopback。
   只写确认过的问题。

## 规则
只读，不改代码。临时脚本放 `/tmp` 或测试服务器，不留在仓库。不跑 e2e。

## 产出
在 `docs/review/Q1-findings.md` 末尾追加「## 11. 修复复核（Q2）」一节：
- 每条 Q1 问题一行：编号、状态、证据；
- 新发现的问题沿用 Q1 的格式（严重度、位置、触发、建议、按文件归属建议交给谁）；
- 附上 race、vet、govulncheck 结果。

按 AGENTS.md §4 格式回报。
