# FR5-I 交付报告（R5-11 与 R5-17 备份部分）

## 完成情况
- [x] **R5-11（结构化区分「证实非法」与「无法完成证明」）**：
  - 在 `internal/master/store/backup.go` 中新增 `ErrBackupVerifyIncomplete` 与结构化错误 `BackupVerifyError`（实现 `Is`/`Unwrap`，完整保留底层错误链），新增 `classifyBackupSQLiteErr` 严格区分：
    - **证实非法**（`BackupVerifyInvalid` → 匹配 `ErrInvalidBackup`）：非 SQLite 文件头（短读/魔数不匹配）、`SQLITE_CORRUPT`、`SQLITE_NOTADB`、`SQLITE_ERROR` 且明确为 `no such table`/`no such column`/`ON CONFLICT clause does not match`/`malformed`/`file is not a database`，以及成功读出内容后证实存在非法 trigger/view、`integrity_check` 非 `"ok"`、无已应用迁移、`admins` 有效数为 0、schema/PK/唯一约束/外键/索引不匹配、`foreign_key_check` 违例。
    - **无法完成证明**（`BackupVerifyIncomplete` → 匹配 `ErrBackupVerifyIncomplete`，**不**匹配 `ErrInvalidBackup`）：`os.Open`/读取头部的非 EOF I/O 错误、`context.Canceled`/`DeadlineExceeded`、`SQLITE_IOERR`/`BUSY`/`LOCKED`/`NOMEM`/`FULL`/`CANTOPEN`/`INTERRUPT` 以及任意其他运行时 SQL 打开/PRAGMA/查询/扫描/游标迭代（`rows.Err()`）/Prepare 错误。
  - 在 `internal/master/backup/backup.go` 中，`isDefinitiveSQLiteInvalid` 显式排除 `store.ErrBackupVerifyIncomplete`；遇到无法完成证明时返回 `(nil, err)`，保持 `unknown` 状态、**不持久化 `invalid` sidecar**，并阻断本地 `PruneAuto`/`PruneAutoContext` 与远端 `UploadLocalToRemote`（零 PUT/DELETE）。I/O 恢复后无需人工删除 sidecar 即可直接复验为 `verified`。
  - 在 `internal/master/backup/audit_r5_test.go` 新增 `TestAuditR5_11_SQLQueryAndCursorErrorsClassifiedAsIncompleteAndRetryableWithoutDeletingSidecar`：通过包装真实 `modernc.org/sqlite` 驱动的 `database/sql/driver` 连接器，分别在 `PRAGMA integrity_check` 查询层、`PRAGMA integrity_check` 游标迭代层（`driver.Rows.Next` → `rows.Err()`）以及 `SELECT COUNT(*) FROM admins` 查询层注入真实错误，验证上述全链路行为及缺失 `admins` 表仍归类为 `ErrInvalidBackup`。
- [x] **R5-17 备份部分（列表不重复散列大文件，昂贵核验移入受控 worker 并绑定调用 context）**：
  - 在 `internal/master/backup/backup.go` 将原 `readBackupMeta` 拆分为：
    - `readBackupMetaCached(dir, name, expectedSize, expectedModTime)`：供普通 `ListContext` / `Status` 使用，仅读取 sidecar JSON 并校验 `Name`、`Size`、`VerifyVersion`、`SHA256` 非空、`VerifyState` 及归档 `FileModTime`（纳秒 mtime），**对归档正文读字节数为 0**。
    - `readBackupMetaVerified(ctx, dir, name, expectedSize)`：供受控后台 `runVerifyWorker`、`VerifyLegacyBackups`、`PruneAutoContext` 及 `UploadLocalToRemote` 使用，绑定调用方 `ctx` 计算 SHA-256，取消或 I/O 失败立即返回错误并阻断破坏性操作，摘要不匹配则返回未命中触发重新验证。
  - 在 `internal/master/backup/backup.go` 为后台 `verifyQueue` 增加硬上限（`defaultVerifyQueueLimit = 128`，测试可覆写 `verifyQueueLimit`），防止目录内存在大量未校验文件时队列无界增长。
  - 在 `internal/master/backup/backup_create.go` 为新建备份 sidecar 写入 `FileModTime`，新增 `PruneAutoContext(ctx, keep)` 并在 `RunAutoBackup(ctx)` 中透传调用 `ctx`。
  - 在 `internal/master/backup/audit_r5_test.go` 新增 `TestAuditR5_17_ListDoesNotHashCachedArchivesAndVerifyRespectsContextAndQueueLimit`：断言命中缓存的 `ListContext` 调用 `fileSHA256ContextFn` 次数为 0；断言 `readBackupMetaVerified` 与 `PruneAutoContext` 在已取消 `ctx` 下立即返回 `context.Canceled`；断言 `verifyQueueLimit` 生效。

## 修改的文件
- `internal/master/store/backup.go`：新增 `ErrBackupVerifyIncomplete`、`BackupVerifyError`、`classifyBackupSQLiteErr` 与测试用 `SetBackupSQLiteOpenerForTest`，重构 `ValidateSQLiteFile`/`VerifyRestoredSchema`/`PrepareCandidateDB` 的 SQL 错误分类并保留错误链（R5-11）。
- `internal/master/backup/backup.go`：新增 `backupMeta.FileModTime`，拆分 `readBackupMetaCached` 与绑定 `ctx` 的 `readBackupMetaVerified`，`isDefinitiveSQLiteInvalid` 排除 `ErrBackupVerifyIncomplete`，为 `verifyQueue` 增加硬上限（R5-11 / R5-17）。
- `internal/master/backup/backup_create.go`：写入 sidecar `FileModTime`，新增 `PruneAutoContext` 并在 `RunAutoBackup` 中透传 `ctx`（R5-17）。
- `internal/master/backup/remote_ops.go`：远端上传前改用绑定 `ctx` 的 `readBackupMetaVerified`，散列/校验失败时中止上传且不触发远端清理（R5-11 / R5-17）。
- `internal/master/backup/audit_r4_test.go`：更新 `TestAuditR4_H09_SameSizeContentCorruptionDetectedBySHA256` 保持 mtime 不变并直接验证远端上传前 SHA-256 拦截，契合 R5-17 普通列表不读归档正文的设计。
- `internal/master/backup/audit_r5_test.go`：新增 R5-11（SQL 查询/游标层注错全链路）与 R5-17（零散列缓存列表、`ctx` 取消、队列上限）单元测试。

## 验证
1. `scripts/dev/go.sh vet ./...`：退出码 0，无告警。
2. `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 -v -run 'TestAuditR5_|TestAuditR4_|TestAuditR3_N16|TestUploadLocalToRemoteFailsWhenLegacyInspectReturnsNil|TestListContextCancelAndDedupLegacyInspect' ./internal/master/backup`：全部通过（`ok zproxy/internal/master/backup 38.819s`），含：
   - `PASS: TestAuditR5_11_SQLQueryAndCursorErrorsClassifiedAsIncompleteAndRetryableWithoutDeletingSidecar (4.52s)`
   - `PASS: TestAuditR5_17_ListDoesNotHashCachedArchivesAndVerifyRespectsContextAndQueueLimit (1.62s)`
3. `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 -v -run 'TestAuditR2_13|TestAuditR3_N19|TestValidateSQLiteFile' ./internal/master/store`：全部通过（`ok zproxy/internal/master/store 19.291s`）。
4. `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./internal/master/backup`：整包全部通过（`ok zproxy/internal/master/backup 153.917s`）。
5. 未提交 git，未新增迁移文件，未修改 `internal/wire/` 等契约文件。

## 偏离与问题
- **设计取舍（R5-17 列表缓存与静默位翻转检测时机）**：为避免普通 `ListContext` / `GET /api/backups` 每次全量读取并散列大归档文件，缓存命中路径仅校验 sidecar 与归档的 `Name`/`Size`/`VerifyVersion`/`FileModTime`（读取归档字节数为 0）。常规改写导致 `Size` 或 `ModTime` 变化时列表即刻标 `unknown` 并入队后台 worker；若归档遭遇保持 `Size` 与 `ModTime` 不变的静默位翻转/篡改，则在 `PruneAutoContext`、`UploadLocalToRemote`、`VerifyLegacyBackups` 及在线恢复前由 `readBackupMetaVerified` 计算 SHA-256 捕获，保证零误删、零错传、零错恢复。
- 其余无偏离。
