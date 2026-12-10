# DEVBIN1：测试槽位独立编译产物目录

## 背景
v0.0.14 全量回归中 e2e-upd1 偶发失败：所有 e2e 共用远程 `bin/`。upd1 用 `build.sh dev` 编译后，
并发的其他槽位测试用 `build.sh e2e-xxx` 覆盖了 `bin/zproxy-master-linux-*`；upd1 第 5 步重启主控后加载了
非 dev 版本，`AllowUnsignedDevBuild` 为假，`POST /api/nodes/upgrade-batch` 对未签名 manifest 返回 400。
单独重跑通过。同类竞态可能影响任何依赖 `bin/` 中版本号或代码的并发 e2e。

## 目标
每个测试槽位使用自己的编译产物目录，并发 e2e 之间不再互相覆盖二进制。

## 要求
1. `scripts/dev/env.sh` 的 `set_slot_vars` 导出 `ZPROXY_BIN_DIR`：
   - 槽位 0：保持 `bin`（兼容手工 `build.sh`/`up.sh` 和现有习惯）。
   - 槽位 N≥1：`$DEVDATA/bin`（即 `.devdata/slotN/bin`），或其他每槽位独立、位于 `/root/docker/ZProxy` 内的路径。
   - 注意：加锁脚本在获取槽位后会重新调用 `set_slot_vars`，`ZPROXY_BIN_DIR` 必须随之更新。
2. `scripts/dev/build.sh` 输出到 `$ZPROXY_BIN_DIR`（仍保留 `.tmp` + `mv -f` 原子替换和 build.lock 串行）。
3. `deploy/dev/compose.yml` 中主控/Agent 的二进制挂载改为基于 `ZPROXY_BIN_DIR`（保留 `ZPROXY_MASTER_BIN` 覆盖优先级），
   确认 compose 相对路径与 `ZPROXY_BIN_DIR` 的拼接正确（compose 文件在 deploy/dev/，相对路径以它为基准；必要时传绝对路径）。
4. 全部 `scripts/dev/*.sh` 中引用 `bin/zproxy-*`（如 `$(pwd)/bin/zproxy-agent-linux-*`、`\$PWD/bin/...`）改为 `$ZPROXY_BIN_DIR`。
   用 grep 全量排查（`grep -rn 'bin/zproxy' scripts/dev deploy/dev`），e2e-f2 这类自建 `$OUT/bin`、`$WORK_DIR/bin` 的不用改。
   UI 测试镜像、`web.sh`、发布用 `scripts/dev/build.sh [version]` 的默认行为（槽位 0 → `bin/`）不变。
5. `.gitignore` / rsync 排除规则确认不会把 `.devdata/slot*/bin` 同步回本地或被 sync 删除（sync.sh 若对 .devdata 用 --delete 要核对）。
6. 不改 Go 代码、不改契约文件、不提交 git。

## 验收（全部在测试服务器，通过 scripts/dev/*.sh）
- `bash -n` 检查所有改动脚本。
- 并发复现：同时启动 `scripts/dev/e2e-upd1.sh` 与另外两个会以非 dev 版本编译的 slot-aware e2e（如 `e2e-als1.sh`、`e2e-diag1.sh`），三者全部 PASS；
  贴出各自使用的槽位与 `ZPROXY_BIN_DIR`。
- 再跑一个用到 `$(pwd)/bin/zproxy-agent` 挂载的脚本（如 `e2e-nf2.sh` 或 `e2e-d2.sh`）PASS。
- 槽位 0 手工流程：`scripts/dev/build.sh && scripts/dev/up.sh` 后主控 healthz 正常，然后 `scripts/dev/down.sh` 收尾。
- 不需要跑全量回归（Claude 会跑）。

## 交付
按 AGENTS.md 第 4 节格式写交付报告。
