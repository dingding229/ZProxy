# SNA1：Snell 审计模式下 snell-server 无执行权限导致入站不可用

## 现场（生产节点，Agent 0.0.7，Debian 12）
- 节点配置 `snell_server_v6_path=/usr/local/lib/zproxy-agent/snell-v6`（早期 `--with-snell` 安装遗留；目录/文件不是 0755）。
- 开启访问日志后，snell-server 以审计 UID（3000000001）启动，日志反复：
  `fork/exec /usr/local/lib/zproxy-agent/snell-v6: permission denied`，退避重启，入站实际不可用。
- 主控 `config_result` 仍为 `ok:true` 且无 errors，面板看不到任何异常；访问记录为空。
- nft 表 `inet zproxy_audit` 与 conntrack sysctl 均正常。
- e2e-nf3 未覆盖：测试用 snell_bundled 释放到 0755 目录。

## 要求
1. **保证审计 UID 能执行 snell 二进制**（`internal/agent/snell`）：
   - 审计进程启动前，检查二进制能否被审计 UID 执行（路径上每级目录对 other 有 `x`，文件对 other 有 `r+x`；可用 `unix.Faccessat` 不行时自行按 stat 判断，root 进程注意 access 语义）。
   - 不可执行时，把二进制原子复制到 Agent 自管目录 `/usr/local/lib/zproxy-agent/snell-audit/<sha256>/snell-v{5,6}`（上级目录 0755、文件 0755、属主 root），审计进程改用该副本；旧副本按 sha 清理。不要 chmod 用户自己指定的路径/目录。
   - 目录根可配置或与 `SnellExtractDir` 同级推导，测试中可注入。
2. **失败要降级而不是断服**：审计模式启动仍失败（EACCES/EPERM、setuid 失败等）时，该用户进程回退为非审计模式（root 运行、不写 DNS 审计配置），并产生 warning。不得让 Snell 入站因为审计而不可用。
3. **运行期失败上报主控**：snell 进程连续启动失败（如 ≥3 次）或审计降级时，通过已有的 `wire.InboundError`（`warning: ...` 前缀）或已有的状态上报通道告知主控，使入站列表/节点详情能看到错误；恢复后清除。只允许 add-only 的 wire 变更，优先复用现有字段。前端如已有入站错误展示则确认能显示，无则在入站行加一个告警标记（复用现有组件）。
4. **测试**：
   - 单元测试覆盖：不可执行时复制副本、可执行时直接用原路径、降级路径、warning 产生与清除（-race）。
   - `scripts/dev/e2e-nf3.sh` 增加一个场景（或新 `e2e-sna1.sh` 并加入 `regress.sh`）：把 snell 二进制放在 0700 目录、通过 `snell_server_v6_path` 指定，开启访问日志，验证 Snell 可连通且访问记录有 Snell 条目。
5. 更新 `CHANGELOG.md` `[Unreleased]`（Agent 段）。

## 验证
- `scripts/dev/go.sh vet ./...`、`CGO_ENABLED=1 scripts/dev/go.sh test -race ./internal/agent/...`
- `scripts/dev/regress.sh nf3 snc1 m4 sna1(若新增)`；如改前端则 `ui` 和 web lint/build。

## 约束
- 在主仓库 `/Volumes/SSD/项目/ZProxy` 工作（不是 .wt）。不得 commit。不改契约文件（wire 仅 add-only）。
