# FA-I｜ZProxy v1.0.0 发布前最终审核（备份恢复与部署）

- **审核基线**：工作区 `/Volumes/SSD/项目/ZProxy/.wt/w17`，HEAD `2b52c14`（`int19`）
- **审核范围**：
  - 备份与恢复：`internal/master/backup/**`、`internal/master/store/backup.go`、`internal/master/server/backup*.go`
  - 恢复锁与 journal：`internal/master/backup/lock_*.go`、`journal.go`、`cmd/master/main.go`
  - 部署与安装：`deploy/**`、`internal/master/install/**`、`scripts/proxy/**`、`scripts/fetch-*.sh`、`scripts/release/release.sh`
  - 服务单元：`deploy/agent/zproxy-agent.service`、`deploy/agent/zproxy-agent.openrc`
- **审核方式**：逐文件静态精读，未修改任何源码，未执行 git 写操作。

## 一、总体评估

核心恢复事务协议（R2/R3 已落地的 `flock` 排他/共享锁、先写 `committed` 再开连接池、按文件所有权双中断幂等回滚、`db_instance_id` 实例复核、基于内嵌迁移的主键/唯一/外键/索引结构预检、首装密码文件幂等领取、`install-agent.sh` Ed25519 验签与内置 nginx 订阅路径脱敏）整体闭合良好，未发现明文令牌/密码/密钥泄露至主控日志。

本次复核共发现 **13 项**问题：**高 2 项、中 6 项、低 5 项**。其中 2 项高严重度问题均集中在**节点安装/重装脚本与 OpenRC 单元同新版升级 journal（R2-07/N10）的衔接处**，建议在 v1.0.0 发布前优先修复。

---

## 二、高严重度发现

### FA-I-01｜重装脚本未清理 `install-journal.json`，导致异常中断升级后重装无法启动
- **严重度**：高
- **位置**：`internal/master/install/install-agent.sh.tmpl:394-395`（另 `:229` 卸载路径遗漏 `.prev.pre-upgrade`）；对照 `internal/agent/upgrade/journal.go:115,334`
- **触发条件**：节点在线升级中途异常崩溃，在 `${DATA_DIR}/upgrade/` 下残留 `install-journal.json`（以及可能残留的 `${BIN_PATH}.prev.pre-upgrade`）；随后运维人员重新运行 `install-agent.sh` 重装/修复 Agent。
- **后果**：重装脚本仅删除 `${DATA_DIR}/upgrade/state.json`，未删除 `install-journal.json`，同时覆盖了 `BIN_PATH` 与 `${BIN_PATH}.prev`。随后 `systemctl restart zproxy-agent` 触发 `ExecStartPre=/usr/local/bin/zproxy-agent ... -check-rollback`，`RecoverInstallJournal` 读取残留的 `install-journal.json` 并发现其 `OldSHA256`/`NewSHA256` 与新装二进制及 `.prev` 均不匹配，返回错误导致 systemd 拒绝启动服务，重装无法自愈。
- **建议修法**：
  1. 在 `install-agent.sh.tmpl:395` 同步清理 `${DATA_DIR}/upgrade/install-journal.json` 与 `${BIN_PATH}.prev.pre-upgrade`；
  2. 在 `do_uninstall`（`:229`）一并删除 `${BIN_PATH}.prev.pre-upgrade`。

### FA-I-02｜OpenRC 服务单元 `start_pre` 仍吞掉 `-check-rollback` 失败
- **严重度**：高
- **位置**：`deploy/agent/zproxy-agent.openrc:24-26`（对照 `deploy/agent/zproxy-agent.service:9`）
- **触发条件**：Alpine/OpenRC 节点在升级安装或回滚中途崩溃，重启时 `-check-rollback` 检测到无法确定的安装状态或回滚失败并返回非零退出码。
- **后果**：`start_pre()` 末尾带有 `|| true`，静默吞掉 `-check-rollback` 的失败退出码并继续启动 `zproxy-agent`，违背 N10「无法确定当前安装状态时不得进入正常服务」的约束，与已移除 `-` 前缀的 systemd 单元行为不一致。
- **建议修法**：移除 `deploy/agent/zproxy-agent.openrc:25` 的 `|| true`，让 `-check-rollback` 失败直接中止服务启动并在 stderr 输出排障提示。

---

## 三、中严重度发现

### FA-I-03｜远端上传在无 sidecar 且现场验证失败时静默跳过解压尺寸检查
- **严重度**：中
- **位置**：`internal/master/backup/remote_ops.go:158-167`
- **触发条件**：上传一份缺少 `.meta.json` 的旧本地备份时，备份目录空间不足或无写权限导致 `inspectAndBackfillBackupMeta` 创建临时文件失败并返回 `(nil, err)`。
- **后果**：调用处忽略了错误且 `inspected == nil`，`ok` 保持 `false`，直接跳过 `maxUncompressedSize` 与 `RemoteRestorable` 检查，继续加密上传一份可能无法在线恢复（或已损坏）的备份。
- **建议修法**：当 `inspected == nil` 时不得跳过校验，直接调用 `s.finishUploadResult` 返回带上下文的错误并中止上传。

### FA-I-04｜`GET /api/backups` 遇到无 sidecar 旧备份时缺少取消透传与并发去重
- **严重度**：中
- **位置**：`internal/master/backup/backup.go:406,535-566`
- **触发条件**：备份目录存在较大的无 sidecar 旧备份（例如数百 MiB），多个前端标签页或并发请求同时调用 `GET /api/backups`，或客户端在中途超时断开。
- **后果**：`Status(ctx)` 调用 `s.List()` 内部固定使用 `context.Background()`，不会随请求取消而中止解压与 `PRAGMA integrity_check`；同时缺乏按文件名去重/互斥，并发请求会各自创建 `.inspect-meta-*.db` 并行重复解压与校验同一文件，导致不必要的磁盘写入、CPU 与内存占用。
- **建议修法**：新增 `ListContext(ctx)` 由 `Status(ctx)` 透传 `ctx`，并对单文件 `inspectAndBackfillBackupMeta` 增加按文件名的互斥/合并（或 singleflight），避免并发重复解压同一旧备份。

### FA-I-05｜创建备份写元数据失败时在目录中残留无 sidecar 的孤立备份文件
- **严重度**：中
- **位置**：`internal/master/backup/backup_create.go:250-348`
- **触发条件**：`os.Rename(tmpGZ, finalPath)`（`:250`）成功后，磁盘满或权限故障导致 `writeBackupMetaFn(s.dir, meta)`（`:346`）返回错误。
- **后果**：`createBackupLocked` 向上返回错误（`RunAutoBackup` 将本次备份记为失败），但 `finalPath` 已留在备份目录中成为孤立文件；下次 `List()` 会将其视为旧备份再次全量解压并尝试补写元数据。
- **建议修法**：若 `writeBackupMetaFn` 失败，在返回错误前尽力清理刚发布的 `finalPath` 并 `syncDir`（或在 `os.Rename(tmpGZ, finalPath)` 前先将元数据写入临时文件并在重命名失败时统一回滚）。

### FA-I-06｜备份配置与远端备份配置保存非原子事务，故障时可产生半写入
- **严重度**：中
- **位置**：`internal/master/backup/remote.go:305-324`、`internal/master/backup/backup.go:356-365`
- **触发条件**：`SaveRemoteSettings` 依次循环执行 12 次独立的 `s.store.SetSetting`（`SaveSettings` 执行 3 次），在中途遇到 SQLite 写失败、磁盘满或请求取消。
- **后果**：部分配置项已提交而其余项仍保留旧值（例如新 `endpoint` 已落盘但 `secret_key_enc` 或 `passphrase_enc` 未更新），造成配置状态不一致，可能引发后续认证失败或凭据错配。
- **建议修法**：在 `store` 层提供单事务的 `SetSettings(ctx, map[string]string)` 方法，`SaveSettings` 与 `SaveRemoteSettings` 均通过单事务原子提交。

### FA-I-07｜官方 `scripts/proxy/Caddyfile` 日志脱敏指令语法错误且覆盖不全
- **严重度**：中
- **位置**：`scripts/proxy/Caddyfile:16-24, 34-42`
- **触发条件**：用户直接参照 `scripts/proxy/Caddyfile` 部署 Caddy v2 外层反代。
- **后果**：
  1. 第 21 行 `request>uri replace "/sub/" "/sub/***"` 语法无效：Caddy v2 `log_filter` 的 `replace` 仅接受 1 个参数（整字段替换），传入 2 个参数会导致 Caddy 启动报错（正则替换指令应为 `regexp`）；且即使按子串替换理解，仅替换 `"/sub/"` 仍会保留其后的明文订阅令牌；
  2. 场景 2（`sub.example.com`，`:34-42`）未配置任何日志脱敏，且所有场景均未脱敏 `Referer` 头，存在订阅令牌写入反代访问日志的风险。
- **建议修法**：改为 `regexp "/sub/.+" "/sub/***"`（同步覆盖 `/s/` 及子路径前缀），增加 `request>headers>Referer` 脱敏，并在场景 2 同样启用脱敏日志块。

### FA-I-08｜异常崩溃后备份目录残留的上传/远端/vacuum 临时文件无启动自清理
- **严重度**：中
- **位置**：`internal/master/server/backup.go:349-362`、`internal/master/backup/remote_ops.go:169-174,358-365`、`internal/master/backup/backup_create.go:191-225`
- **触发条件**：上传恢复（最高 512 MiB）、远端加密上传/解密下载或 `VACUUM INTO` 期间主控被 `SIGKILL` 或宿主机掉电。
- **后果**：`.tmp/upload-*.tmp`、`.remote-upload-*.tmp`、`.remote-restore-*.tmp`、`.vacuum-*.db`、`.backup-*.tmp` 等大体积临时文件仅靠 `defer os.Remove` 清理，异常终止后永久残留，长期占用数据卷磁盘空间。
- **建议修法**：在 `backup.Service` 初始化/启动阶段（且未持活跃恢复锁时）扫描并清理备份目录下的孤立临时文件与 `.tmp/upload-*.tmp`。

---

## 四、低严重度发现

### FA-I-09｜Docker `entrypoint.sh` 静默吞掉数据目录 `chown` 错误
- **严重度**：低
- **位置**：`deploy/docker/entrypoint.sh:181-183`
- **触发条件**：`/var/lib/zproxy` 挂载在只读卷或启用 `root_squash` 的 NFS 上导致 `chown -R 10001:10001` 失败。
- **后果**：`2>/dev/null || true` 吞掉全部错误信息，容器随后启动 `zproxy-master` 才因权限问题失败退出，增加排障成本。
- **建议修法**：保留错误输出或在 `chown` 失败时打印明确的 stderr 警告；并在启动前检查 `/var/lib/zproxy` 对 uid `10001` 是否可写。

### FA-I-10｜`ZPROXY_BASE_PATH` 含点号时直接拼入 nginx 正则未转义
- **严重度**：低
- **位置**：`deploy/docker/entrypoint.sh:37,118,132`、`deploy/docker/nginx.conf.template:28-29,136-137`
- **触发条件**：用户设置包含 `.` 的子路径（如 `ZPROXY_BASE_PATH=/v1.0`，`entrypoint.sh:37` 白名单明确允许 `.`）。
- **后果**：`${BASE_PREFIX}` 未转义即拼入 `map` 正则、`location ~` 与 `rewrite`，其中的 `.` 会按正则通配任意字符（例如 `/v1x0/sub/...` 也会命中脱敏或重写规则）。
- **建议修法**：在 `entrypoint.sh` 中生成转义变量 `BASE_PREFIX_REGEX`（将 `.` 转义为 `\.`）专门用于 nginx 正则位置。

### FA-I-11｜S3/WebDAV 非 `List` 接口错误响应体未统一截断
- **严重度**：低
- **位置**：`internal/master/backup/remote_s3.go:156-157,292-294,316-317`、`internal/master/backup/remote_webdav.go:144-145,270-272,291-292`、`internal/master/server/backup_remote.go:297`
- **触发条件**：远端 S3/WebDAV 在 `Put`/`Get`/`Delete` 返回 4xx/5xx 含大段 XML/HTML 错误体。
- **后果**：最多读取 4096 字节并原样拼入 error，未像 `List` 那样经 `truncateRemoteErrBody` 限制在 512 字节；`handleUploadBackupRemote` 将 `err.Error()` 直接放入 HTTP 响应与告警消息，输出冗长。
- **建议修法**：统一使用 `truncateRemoteErrBody(body)` 截断远端错误体。

### FA-I-12｜在线恢复流程在运行日志中缺少起止摘要与实例代次字段
- **严重度**：低
- **位置**：`internal/master/backup/backup_restore.go:96-375`
- **触发条件**：管理员通过 Web/上传/远端发起数据库恢复，事后排查恢复耗时、恢复前后库实例切换或异常重试。
- **后果**：当前仅在失败或清理警告时打日志，正常恢复成功时在 `backup` 层无结构化 `INFO` 记录（缺少 `source`、`db_path`、`old_instance_id`、`new_instance_id`、`pre_restore_backup`、`duration_ms` 等关键字段），故障溯源时难以从 `master.log` 快速对齐时间线。
- **建议修法**：在 `restoreFromReaderLocked` 开始与 `committed` 完成后各补一条结构化 `INFO` 日志（仅记录上述元信息，不记录密码/口令/密钥）。

### FA-I-13｜`docker-compose.yml` 初始密码注释过时
- **严重度**：低
- **位置**：`deploy/docker/docker-compose.yml:23`
- **触发条件**：用户首次部署时阅读 `docker-compose.yml` 注释寻找默认管理员密码。
- **后果**：注释仍写「不设置则自动生成并打印到日志」，但实际行为已改为写入 `/var/lib/zproxy/initial-admin-password`（日志仅提示文件路径），可能误导用户。
- **建议修法**：更新注释说明随机密码写入数据目录 `initial-admin-password`（0600，首次登录或改密后自动删除）。

---

## 五、已核实无问题的关键路径（摘要）
- **恢复锁与 journal 协议**：`internal/master/backup/lock_unix.go`、`journal.go`、`backup_restore.go`、`cmd/master/main.go` 的 `LOCK_EX`/`LOCK_SH` 互斥、原子降级交接、先写 `committed` 再开连接池、跨目录双目录 `syncDir`、双中断幂等回滚逻辑一致且无吞错。
- **恢复预检与会话隔离**：`internal/master/store/backup.go` 的 `VerifyRestoredSchema` 从内嵌迁移生成表/列/主键顺序/唯一/外键/索引列清单且错误不缓存；`PrepareCandidateDB` 清空管理与门户会话并轮换 `db_instance_id`。
- **加密流与密钥脱敏**：`internal/master/backup/crypto.go` 的 AES-256-GCM + scrypt 分块认证（含 header/idx/final AAD 与尾部多余字节校验）正确；`remote.go` 与 `sigv4.go` 未将密钥/口令打印到日志。
- **内置 nginx 脱敏与发布公钥 fail-closed**：`deploy/docker/nginx.conf.template` 与 `scripts/proxy/nginx.conf` 的 `$uri` / `Referer` 脱敏及 `internal/master/install/install.go` 非开发构建无公钥 fail-closed 均已正确落实。
