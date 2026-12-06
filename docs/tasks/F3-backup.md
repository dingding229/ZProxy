# 任务单 F3：自动备份与恢复（合并 Forward-Go）

先读：
- `AGENTS.md`；
- `docs/DESIGN.md` §8（SQLite，在线备份用 `VACUUM INTO`）；
- `docs/design/forward-merge.md`。

参考：Forward-Go 的 `backend/internal/panel/backup*.go`，可以 clone `https://github.com/dingding229/Forward-Go` 到 `/tmp` 阅读。功能点照搬，实现按 ZProxy 的结构写，不复制代码。

规则：
- **不改 `internal/wire/`，不改 `web/`**（前端由 T2 之后接）。
- 只动以下位置：
  - `internal/master/backup/`（新包）；
  - `internal/master/server/backup.go`；
  - `internal/master/store/` 下与备份相关的新文件；
  - 主控启动处的一行接线；
  - `internal/master/server/settings.go` 里的备份设置项；
  - 必要的测试和 `scripts/dev/e2e-f3.sh`。

其他会话正在并行改协议、转发和入站，不要碰它们的文件。新增迁移的话，编号用 `00007`：F1 会给 goose 开启 AllowOutofOrder，F1 未落地前不要依赖这一点；最好不需要迁移，设置存在现有的 `settings` 表里。

## 1. 备份文件
- 格式：用 `VACUUM INTO` 生成一致快照，gzip 压缩，文件名 `zproxy-YYYYMMDD-HHMMSS.db.gz`（主控时区）。
- 存放在数据目录下的 `backups/` 里，目录权限 0700，文件权限 0600。
- 文件名严格校验，防止路径穿越。
- 写入流程：先写临时文件，fsync 后再 rename，然后 fsync 目录。失败时清理临时文件。
- 同一时刻只允许一个备份或恢复在进行，其他请求返回 409 `backup_busy`。

## 2. 自动备份
- 设置项：
  - `backup.enabled`，默认 true；
  - `backup.time`，默认 `04:00`，主控本地时区；
  - `backup.keep`，默认 7，范围 1–90。
- 调度：
  - 每天在设定时间执行；
  - 主控启动时如果上一次应执行的备份被错过（停机期间），启动 1 分钟后补做一次；
  - 执行后按 keep 删除最旧的自动备份。手动备份不计入 keep，也不会被自动删除。
- 最近一次结果（时间、成功或失败、文件名、大小、错误信息）存在 settings 里。
- 失败写 error 日志，也写进审计（系统操作）。

## 3. API（需登录，风格和错误格式与现有接口一致，全部写审计）
- `GET /api/backups`：列出文件（名称、大小、创建时间、`auto` / `manual`），同时返回设置和最近一次结果、下次计划时间。
- `PUT /api/backups/settings`：修改设置。
- `POST /api/backups`：立即手动备份，返回文件信息。
- `GET /api/backups/{name}/download`：流式下载。
- `DELETE /api/backups/{name}`
- `POST /api/backups/restore`，两种方式：
  - JSON `{name}` 用服务器上已有的备份恢复；
  - `multipart` 上传一个 `.db.gz` 或 `.db` 文件恢复，上限 512 MiB。
- 恢复流程：
  1. 校验：能解压；是 SQLite；`PRAGMA integrity_check` 通过；goose 版本不高于当前程序支持的版本（低于时恢复后自动迁移）；包含 `admins` 表且至少有一个管理员。
  2. 恢复前自动对当前库做一次 `pre-restore` 备份（手动类型）。
  3. 关闭所有数据库连接，原子替换数据库文件（同时删掉 `-wal` 和 `-shm`），重新打开并迁移。
  4. 所有 Agent 断开重连，重新下发配置；所有会话失效，要求重新登录。
  5. 要求请求体带当前管理员密码二次确认（`password` 字段），否则返回 403。
  - 恢复失败时回滚到原库，主控保持可用。

## 4. 测试
- 单元测试（`-race`）：
  - 文件名校验；
  - keep 清理只删自动备份；
  - 错过备份的补做逻辑（注入时钟）；
  - 并发互斥；
  - 恢复的校验分支（坏 gzip、非 SQLite、integrity 失败、版本过高、无管理员）；
  - 恢复失败回滚。
- `scripts/dev/e2e-f3.sh`（测试环境有锁，自动排队）：
  1. 建几个用户和入站，手动备份；
  2. 删除一个用户；
  3. 用备份恢复，用户回来了，Agent 重连后配置的 revision 正确，旧会话失效；
  4. 上传一个坏文件，返回 400，数据不变；
  5. 把自动备份时间设到 1 分钟后，等它执行并检查 keep 清理。
  - 另外 `e2e-m1` 必须仍然通过。

## 5. 交付
按 AGENTS.md §4 格式交付，附上：API 示例、设置项说明、给前端的字段说明（交给 T2）。
