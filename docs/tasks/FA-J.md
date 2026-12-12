# FA-J｜ZProxy v1.0.0 发布前最终审核报告（升级与发布）

> 审核基线：`int19`（`2b52c14`），工作区 `/Volumes/SSD/项目/ZProxy/.wt/w18`  
> 审核范围：`internal/agent/upgrade/**`、主控升级下发/outbox/ACK（`internal/master/server/upgrades.go`、`internal/master/server/install.go`、`internal/master/hub/hub.go`、`internal/master/hub/session_dispatch.go`、`internal/master/store/upgrades.go`、`internal/master/releasesync/**`、`internal/master/install/**`、`internal/agent/client/**`、`cmd/agent/main.go`）、`scripts/release/release.sh`、`cmd/zproxy-release/main.go`、`internal/release/**`。  
> 本轮仅静态源码审核，未修改业务代码、未提交 Git、未执行 `regress.sh`。

## 一、总览

本次共发现 **12 项问题**：**高 2 项、中 8 项、低 2 项**。  
整体上 R2/R3 阶段引入的安装/回滚 journal、单一确认入口、连续存活窗口、持久 outbox + 主控 ACK 与发布公钥 fail-closed 机制已经闭合了主要掉电与签名降级风险；但仍存在两处发布前建议修复的高危问题（切换后 `FlushTraffic` 失败引发僵尸进程/误报失败；批量升级 90s 超时覆盖真实安装终态）以及若干中危运维/一致性缺口（重装脚本未清维护模式标记、同版本重装掉电边界、发布脚本远端临时私钥路径等）。

---

## 二、高严重度发现

### FA-J-01（高）｜切换后 `FlushTraffic` 失败导致旧进程滞留僵尸、OpenRC 断服并向主控误报 `failed`
- **文件:行**：`internal/agent/upgrade/upgrader.go:433-448,473-494`、`internal/agent/client/handlers.go:595-607`
- **触发条件**：`SwitchoverWithID`（systemd）或 `switchoverOpenRC`（OpenRC）已完成磁盘正式二进制替换与 `MarkUnconfirmed`，并已执行 `onSwitched()`（置 `draining=true`）与 `StopAccepting()`（关闭全部监听端口）及连接排空；随后在最后一步 `u.cfg.Hooks.FlushTraffic()` 写流量交接文件失败（如磁盘满/I/O 错误）返回 `err`。
- **后果**：
  1. `client/handlers.go:595-602` 将 `SwitchoverWithID` 的任何非 nil 错误都当成「切换失败」处理：调用 `reportFail(err)`、清空 `switching=false` / `upgradeInProgress=false` 并 `return`，**不再调用 `c.onUpgradeExit()`**。
  2. systemd 模式下：新子进程已在运行且 `MAINPID` 已切换、磁盘已是新版，旧进程却在 `StopAccepting()` 后滞留不退出，且若重连或暂存发送 `failed`，会把主控任务标为终态 `failed`，遮蔽真实正在运行的新版本。
  3. OpenRC 模式下：旧进程在 `StopAccepting()` 后已停止监听所有代理端口，但因不退出，`supervise-daemon` 不会拉起新版二进制，**导致节点代理服务完全中断**，且主控收到 `failed`。
- **建议修法**：
  - 将「已提交切换（不可再回退到旧进程继续服务）」与「切换前失败」明确区分（例如返回带类型的 `PostSwitchoverError` 或在 `FlushTraffic` 失败后记录严重错误日志但不走 `reportFail`）。
  - 一旦 `runInstallTransaction` 与 `StopAccepting()` 已执行，旧进程不得恢复接收新升级或上报 `PhaseFailed`；`FlushTraffic` 失败应仅记录 `Error` 级结构化日志（可附本地告警标记），并继续调用 `c.onUpgradeExit()` 正常退出，让新进程（或 OpenRC `supervise-daemon`）接管服务。

### FA-J-02（高）｜批量升级 90s 超时无条件覆盖数据库为 `failed`，导致真实成功被主控丢弃
- **文件:行**：`internal/master/server/upgrades.go:583-621`、`internal/master/hub/session_dispatch.go:661-666`
- **触发条件**：管理员触发批量升级（`POST /api/nodes/upgrade` 或 `upgrade-batch`），某节点因跨国网络慢下载 Agent 二进制（几十 MiB）或等待排空超过 90 秒；节点在 95 秒时实际完成下载、切换并落盘 `installed`，随后满观察期上报 `confirmed`。
- **后果**：
  1. `upgrades.go:596-601` 在 90s `ctx.Done()` 时不校验当前任务状态，直接把 `rec.ID` 更新为终态 `failed ("upgrade timed out")`，且中断后续批次节点。
  2. 节点实际已完成升级并在 95s/395s 上报 `installed` / `confirmed` 时，`session_dispatch.go:661-666` 看到数据库已是终态 `failed`，直接忽略上报并向 Agent 回复 `upgrade.result.ack` 清空 Agent outbox。
  3. 结果：节点实际已运行新版，面板与数据库却永久显示该次升级 `failed`。
- **建议修法**：
  - 将批量单节点等待超时改为仅停止阻塞等待（或显著拉长下载/切换超时，如按阶段区分），若确实要标记超时失败，必须在 SQL `UPDATE ... WHERE id = ? AND state IN ('pending', 'downloading', 'switching')` 做条件更新，绝不覆盖已进入 `connected`/`ready`/`installed`/`succeeded`/`rolled_back` 的记录；且超时写入时记录带 `node_id`、`upgrade_id`、`err` 的日志。

---

## 三、中严重度发现

### FA-J-03（中）｜`install-agent.sh` 重装未清理 `maintenance.json` 与 `install-journal.json`，节点无法通过重装脱离维护模式
- **文件:行**：`internal/master/install/install-agent.sh.tmpl:389-390`
- **触发条件**：节点因升级/回滚异常进入维护模式（磁盘存在 `${DATA_DIR}/upgrade/maintenance.json` 或残留 `install-journal.json`），管理员按运维手册重新执行 `install-agent.sh` 覆盖安装正常二进制并重启服务。
- **后果**：安装脚本第 390 行仅执行 `rm -f "${DATA_DIR}/upgrade/state.json"`，未清理 `maintenance.json` 和 `install-journal.json`。新安装的 `zproxy-agent` 启动后在 `cmd/agent/main.go` 立即读到旧 `maintenance.json`（或摘要不匹配的旧 `install-journal.json`），再次进入维护模式，无法恢复正常代理服务。
- **建议修法**：在 `install-agent.sh.tmpl:390` 原子替换二进制成功后，一并清理 `"${DATA_DIR}/upgrade/state.json"`、`"${DATA_DIR}/upgrade/install-journal.json"`、`"${DATA_DIR}/upgrade/maintenance.json"` 与 `"${DATA_DIR}/upgrade/outbox.json"`（或至少前三个），并在注释中说明重装即重置升级事务状态。

### FA-J-04（中）｜主控 `handleUpgradeResult` 对 `UpgradeID==0` 缺失记录与未知 `UpgradeID` 未回复 ACK，导致 outbox 永久重发及 `finished_at=0`
- **文件:行**：`internal/master/hub/session_dispatch.go:605-611,633-638`
- **触发条件**：
  1. 场景 A：由旧版父进程升级至新版后（`UpgradeID == 0`），节点上报 `confirmed` 或 `rolled_back` 时主控库中尚无 `agent_upgrades` 记录（`GetLatestAgentUpgrade` 返回 `ErrNotFound`）或遇瞬时 DB 错误。
  2. 场景 B：主控恢复旧备份或定时任务 `CleanupOldAgentUpgrades` 清理了旧记录后，Agent 重连重发持久 `outbox.json` 中的旧 `UpgradeID > 0` 终态。
- **后果**：
  - 场景 A：未区分 `store.ErrNotFound` 与真实 DB 错误；调用 `CreateAgentUpgrade` 时吞掉错误且写死 `finished_at = 0`（破坏终态记录时间戳），随后直接 `return` **未调用 `ackTerminal()`**，导致 `upgrade.v2` Agent 每次重连反复重发该 outbox 条目。
  - 场景 B：`GetAgentUpgradeByID` 返回 `store.ErrNotFound` 时直接 `return` 不发 ACK，Agent 侧该 outbox 条目永久无法清除，每次重连都触发主控 Warn 日志。
- **建议修法**：
  - `UpgradeID == 0` 分支：仅在 `errors.Is(err, store.ErrNotFound)` 时创建带正确 `finished_at` 的终态记录（DB 错误则不 ACK 等重试），创建成功后调用 `ackTerminal()`。
  - `UpgradeID > 0` 分支：严格区分 `errors.Is(err, store.ErrNotFound)`（任务已不存在，对终态可幂等回复 ACK 解除 Agent 永久重发并记 Warn）与真实 DB 错误（拒绝 ACK 保留重试）。

### FA-J-05（中）｜同版本重装（`OldSHA256 == NewSHA256`）在 `prepared` 阶段掉电会误入维护模式
- **文件:行**：`internal/agent/upgrade/journal.go:577-618`
- **触发条件**：对节点执行同版本重装（正式二进制与新二进制内容相同，`OldSHA256 == NewSHA256`），且在写入 `JournalStagePrepared` 之后、备份 `.prev` 之前掉电或 `kill -9`。
- **后果**：重启后 `RecoverInstallJournal` 在第 580 行先判断 `binSHA == j.NewSHA256`（因新旧摘要相等而命中 Case A），随后第 611 行检查 `.prev` 摘要发现 `.prev` 不存在或仍是更早版本的 `.prev`，直接返回 `MaintenanceRequiredError("install_prev_mismatch")`，导致节点误入维护模式。
- **建议修法**：在 `RecoverInstallJournal` 中当 `strings.EqualFold(j.OldSHA256, j.NewSHA256)` 时，依据 `j.Stage` 判定分支：`JournalStagePrepared` / `JournalStagePrevBackedUp` 走 Case B 中止清理；`JournalStageBinaryReplaced` / `JournalStageStateWritten` 走 Case A 完成或清理。

### FA-J-06（中）｜安装事务失败回退与恢复路径存在吞错，可能提前删除 journal
- **文件:行**：`internal/agent/upgrade/journal.go:411-440,455-461,488-492,585-586,857-858`
- **触发条件**：`runInstallTransaction` 在 Stage 1/2/3 失败并尝试 `restorePrev()` 时，磁盘遇 I/O 或权限错误导致 `restorePrev()` 失败；或 `RecoverInstallJournal` / `recoverRollbackJournal` 中 `chmodFn`、`syncDirFn` 失败。
- **后果**：
  - `journal.go:412-413,418-419,428-429,439-440,447-448,457-458,489-490` 均忽略 `restorePrev()` 返回值，无条件执行 `_ = removeInstallJournal(req.DataDir)`；若 `.prev` 还原失败，删除 journal 会导致下次重启无法按 `PriorPrevSHA256` 恢复原有 `.prev`。
  - 第 585-586、857-858 行忽略 `chmodFn` 与 `syncDirFn` 错误，可能使恢复后的二进制缺少 `0755` 执行权限或目录项未持久化。
- **建议修法**：仅当 `restorePrev()` 返回 `nil` 时才删除 `install-journal.json`；`chmodFn` 与 `syncDirFn` 失败应返回错误而非吞掉。

### FA-J-07（中）｜发布脚本远端临时私钥使用可预测 `/tmp` 路径且异常中断可能滞留；生产代码含无门控测试暂停钩子
- **文件:行**：`scripts/release/release.sh:121-136`、`internal/agent/upgrade/journal.go:464-467,793-796`
- **触发条件**：
  1. `release.sh` 使用 `REMOTE_KEY_TMP="/tmp/zproxy-rel-key.$$.$(date +%s)"` 并在 `ssh` 中用 `cat >` 写入私钥；若构建过程中本地脚本被 `SIGKILL` 或 SSH 断连，`trap cleanup_release EXIT` 不会执行。
  2. `journal.go` 在生产二进制中无构建标签门控地读取 `ZPROXY_UPGRADE_TEST_PAUSE_AFTER_REPLACE_FILE` 与 `ZPROXY_UPGRADE_TEST_PAUSE_AFTER_ROLLBACK_REPLACE_FILE`，向环境变量指定的任意路径写文件并 `time.Sleep(30s)`。
- **后果**：
  - 构建机 `/tmp` 存在私钥滞留风险（以及共享主机下的可预测文件名竞争）。
  - 生产二进制暴露不必要的测试注入面（虽然修改 Agent 环境变量本身已具备宿主机权限，但不应将测试阻塞/任意路径写留在正式发布逻辑中）。
- **建议修法**：
  - `release.sh` 改用远端 `mktemp`（权限 `0600`，放在受限临时目录如 `$REMOTE_DIR/.tmp` 或 `mktemp -t`）或直接通过 `docker run -i` stdin 传入私钥给 `zproxy-release sign -key-file -`，使私钥永不落远端磁盘。
  - 两个测试暂停环境变量限制在 `dataDir/upgrade/` 内或通过 `release.AllowUnsignedDevBuild` / 专用构建标签启用（若 e2e 需正式版本号，可校验路径位于 `filepath.Join(dataDir, "upgrade")` 下）。

### FA-J-08（中）｜单节点升级未防重复并发下发；`listAgentReleases` 吞公钥解析错误且无公钥时误标 `Signed: true`
- **文件:行**：`internal/master/server/upgrades.go:103,130-137,286-349,379-382`
- **触发条件**：
  1. 管理员对同一在线节点连续点击两次升级，或单节点升级与批量升级并发针对同一节点。
  2. `release.PublicKeys` 配置错误无法解析，或无公钥构建下目录内存在任意非空 `manifest.json.sig` 文件。
- **后果**：
  - 重复下发会插入第二条 `agent_upgrades` 记录，被 Agent 以 `"upgrade already in progress"` 拒收并写为 `failed`，导致 `GET /api/nodes/{id}/upgrade` 展示 `failed`，掩盖实际正在进行/已安装的第一条升级任务；另第 380 行 `hub.Send` 失败后 `_ = s.store.UpdateAgentUpgradeStateForInstance(...)` 吞错，写失败会让记录永久卡在 `downloading`。
  - `upgrades.go:103` `keys, _ := release.TrustedKeys()` 吞掉解析错误，落入第 132 行 `len(keys) == 0` 分支，将任意非空 `.sig` 文件展示为 `Signed: true`，误导前端与运维人员。
- **建议修法**：
  - `handleTriggerNodeUpgrade` 下发前检查该节点最新 `agent_upgrades` 记录是否处于非终态（如 `downloading`/`switching`/`connected`/`ready` 且未超时），若在进行中返回 `409 Conflict`；第 380 行回写失败时记 `s.log.Warn`。
  - `listAgentReleases` 中对 `release.TrustedKeys()` 返回错误时记 `s.log.Error` 且一律令 `signed = false`；`len(keys) == 0` 时未做密码学验签，也应设为 `signed = false`。

### FA-J-09（中）｜`hub.go` 版本比较未规范化前导 `v` 易误报 `EventKernelCrash`；`failed` 终态未进持久 outbox
- **文件:行**：`internal/master/hub/hub.go:552-567`、`internal/agent/client/handlers.go:529-544`
- **触发条件**：
  1. 目标版本与 Agent 上报版本存在前导 `v` 差异（如 `1.0.0` vs `v1.0.0`，`release.sh` 会去掉 `v` 而部分测试/自定义构建保留 `v`）。
  2. Agent 下载/验签/自检/切换前失败（`reportFail`）时恰逢 WS 短暂断开且随后 Agent 进程重启。
- **后果**：
  - `hub.go:553` 的 `latest.TargetVersion == hello.AgentVersion` 不匹配，既不推进 `connected`，又使 `upgraded` 为 `false`，在 `node.AppliedRev > 0 && hello.Revision == 0` 时误触发严重级别 `EventKernelCrash` 告警（第 556 行同时吞掉 DB 更新错误）。
  - `handlers.go:529-544` 仅将 `failed` 暂存内存 `c.stashPendingUpgradeResult`，重启即丢失，主控任务永久停在 `downloading`。
- **建议修法**：
  - `hub.go:553` 复用 `normalizeUpgradeVersion` 比对版本，并记录第 556 行更新失败的日志。
  - `handlers.go:529-544` 的 `reportFail` 在 `req.UpgradeID > 0 && c.cfg != nil && c.cfg.DataDir != ""` 时同步写入持久 `upgrade.EnqueueOutbox` 并调用 `c.FlushUpgradeOutbox()`，与 `confirmed`/`rolled_back` 统一走 N26 持久 outbox + ACK 机制。

### FA-J-10（中）｜`releasesync` 目录跳过/重命名健壮性不足、吞错与代理错误日志可能泄露凭据
- **文件:行**：`internal/master/releasesync/sync.go:173-177,193-199,278-286,350-381,395,501-508`
- **触发条件**：
  1. `<data_dir>/dl/agent/<ver>` 存在但内容残缺（如仅含 `manifest.json` 缺二进制，或为无 `manifest.json` 的空/半残目录）。
  2. 配置了带认证信息的 `agent_release_proxy`（如 `http://user:pass@proxy:8080`）且 URL 解析或请求失败。
- **后果**：
  - 仅检查 `manifest.json` 存在即跳过（279 行）会放过缺失二进制/`.sig` 的残缺目录；若 `finalDir` 存在但缺 `manifest.json`，第 378 行 `os.Rename(stageDir, finalDir)` 在 Linux 上永久报 `ENOTEMPTY` 无法自愈。
  - 二进制与清单写入未 `Sync()`；第 174 行 `LoadProxy` 与第 395 行 `CreateEvent` 吞掉 DB 错误。
  - 第 196 行与第 285 行将 `url.Parse` / `hc.Do` 错误直接返回并记入日志，若代理 URL 含 `user:pass@`（**待验证**具体标准库 `url.Error` 对代理认证串的脱敏覆盖范围），存在将代理凭据写入日志或返回给前端的风险。
- **建议修法**：
  - 跳过前校验 `manifest.json`、`manifest.json.sig` 及清单内二进制均存在；提交前若 `finalDir` 已存在残缺目录先移走/删除再原子 rename；`fetchBinaryToFile` 关闭前调用 `f.Sync()`；记录 `CreateEvent` 失败日志；构造/记录代理错误前对 URL `User` 字段脱敏为 `***`。

---

## 四、低严重度发现

### FA-J-11（低）｜排障日志与错误码不足
- **文件:行**：
  - `internal/master/server/upgrades.go:549-625`：`runBatchUpgradeForInstance` 全程无任何 `s.log` 记录，批量升级因单节点下发失败、超时或回滚而中止后续节点时，无法从主控日志定位失败的 `node_id`、`upgrade_id` 及跳过的剩余节点。
  - `internal/agent/client/handlers.go:555-605`：`runUpgrade` 各阶段日志（`starting agent upgrade`、`download/verify failed`、`self-test failed`、`switchover failed`、`old agent finished draining`）均缺少 `upgrade_id` 字段。
  - `internal/master/server/install.go:44-48`：`RenderAgentScript` 因 `ErrReleasePublicKeyMissing` / `ErrReleasePublicKeyInvalid` 失败时，仍返回错误码 `invalid_public_url` 和「主控外部地址（public_url）格式不合法」误导文案。
  - `cmd/agent/main.go:562-565`：`runMaintenanceMode` 构造 `client` 时未传 `client.WithLogPathResolver`，导致维护模式下无法从面板实时拉取 `agent.log`。
- **建议修法**：补齐上述结构化日志字段（`node_id`、`upgrade_id`、`target_version`、`err`）；`handleInstallAgentScript` 按 `errors.Is` 区分 `release_public_key_missing` / `release_public_key_invalid` 与 `invalid_public_url`；`runMaintenanceMode` 补充 `WithLogPathResolver`。

### FA-J-12（低）｜清单版本一致性校验滞后与 CLI 大文件整读内存占用
- **文件:行**：`internal/master/server/upgrades.go:258-261`、`cmd/zproxy-release/main.go:95,213`
- **触发条件**：发布目录名与 `manifest.json` 内 `version` 字段不一致时触发升级；或运行 `zproxy-release manifest/verify` 处理数十 MiB 的 Agent 二进制。
- **后果**：
  - `validateReleaseForUpgrade` 未校验 `m.Version == version`（而 `listAgentReleases` 校验了），会先下发给 Agent，待 Agent 下载完才在 `upgrader.go:170` 报错。
  - `zproxy-release` 用 `os.ReadFile` 一次加载整个二进制到内存，而非流式 `io.Copy` 计算 SHA-256。
- **建议修法**：在 `validateReleaseForUpgrade` 增加 `m.Version != version` 校验；`zproxy-release` 改为流式打开文件计算哈希与大小。
