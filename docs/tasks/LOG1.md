# LOG1：完整日志与快速排障

目标：出问题时，管理员在面板里 1 分钟内看到「什么时候、哪里、什么错、影响谁」，并能一键导出给开发者。
工作目录：下发时指定。允许改 `internal/wire/`（只增不改）。不提交 commit。新表用新迁移（编号接当前最大号）。

## 现状缺口（已核实）
1. 主控日志只到容器标准输出，升级重建容器就没了；compose 没有日志大小限制，会一直涨。
2. 约 60 处 500/502 响应不写原因（routing*.go、port_guard.go、ip_lists.go、v9c_access_rules.go、plans_user.go 等）。
3. 前端只显示“internal server error”，和日志对不上号。
4. 面板只能看在线节点的日志，节点掉线就看不到；主控自己的日志看不到。
5. 后台任务卡死没有任何提示（例如套餐判定死锁）。
6. 前端报错没人知道，没有错误边界，渲染出错整页白屏。

## A 主控日志落盘
- 始终同时写标准输出和 `<data_dir>/logs/master.log`（JSON），20MB×10 份、30 天、压缩。目录 0700、文件 0600。写文件失败只警告，不影响启动。
- 自动备份、恢复不包含也不影响 logs 目录。
- `deploy/docker/docker-compose.yml` 加 json-file 日志上限 20m×5。
- 统一脱敏：logx 加 ReplaceAttr，键名含 token/password/passwd/secret/psk/private_key/authorization/cookie/uuid 的值一律 `***`；URL 中的订阅令牌、Bearer 同样处理。错误文本也过一遍。加测试。

## B 请求编号
- 每个 HTTP 请求生成短编号（12 位），响应头 `X-Request-Id`；请求日志带 `request_id`。5xx 的 error 对象增加 `request_id`。
- 中间件 recover：记录堆栈（Error 级），返回标准 500。流式/WebSocket 已劫持的不再写响应；`http.ErrAbortHandler` 原样抛出。
- 统一入口 `s.serverError(w, r, op, err, attrs...)`：写日志（op、request_id、管理员、err）并返回 500。把上面缺口 2 全部改用它，其他 500 也改用（机械替换，响应码与 code 不变）。加一个静态测试：server 包内不得再出现不写日志的 500。
- 请求日志级别：5xx→Error，4xx→Info，耗时 >3 秒→Warn（SSE、WebSocket、下载除外）。轮询类 GET 成功请求降为 Debug，避免刷屏。
- 前端：5xx 的提示末尾显示「错误编号 xxxxxxxxxxxx」，可点复制。

## C 问题库（核心）
新表 `error_logs`：id、source（master/agent/web）、node_id、level、component、message、fingerprint、count、first_at、last_at、last_request_id、detail（≤8KB，含 err、堆栈）、resolved_at。
- 主控 slog 加一个 handler：Warn/Error 自动入库。按 fingerprint（来源+节点+组件+消息，数字和地址归一）合并计数，内存缓冲 2 秒批量写；缓冲满就丢并计数；写库自身的错误绝不能再触发入库（防递归）。数据库恢复/关闭期间安全。
- 节点：wire 新增 `log.report`（能力 `log.report.v1`），Agent 把 Warn/Error 汇总（同指纹合并）每 10 秒上报一次，断线时本地最多缓 200 条、重连补发。旧 Agent 无此能力则不受影响；旧主控收到会忽略，Agent 只在 welcome/能力允许时发（先确认旧主控对未知消息只打警告，若会刷屏则必须协商）。
- 前端错误：`POST /api/client-errors`（管理员会话）与门户对应接口（门户会话），每会话每分钟 10 条，正文 ≤8KB，脱敏。
- 保留 30 天、最多 5000 条，并入每日清理。处理完可「标记已解决」，再次出现自动变回未解决。
- 新增告警类型「系统错误」：首次出现的 Error 级问题，或 10 分钟内同一问题超过 20 次；同一问题每天最多一条。默认关闭。

## D 后台任务看门狗
- 登记所有周期任务：套餐判定、额度巡检、告警检查、证书续期、自动备份、清理、更新检查、IP 库、ip_list 刷新、配置自愈。记录上次开始/完成/成功/错误/耗时。
- 单次执行超过阈值（默认 max(3×周期, 2 分钟)，长任务单独设置）→ Error 日志 + 全部协程堆栈写 `<data_dir>/logs/stall-<时间>.txt`（最多留 5 份）+ 进问题库。每次卡死只报一次。不自动重启。
- 各主要锁的等待不用单独监控，任务超时已能覆盖；`EvaluateUsers`（流量触发）也要登记。
- Agent 同样：心跳、流量上报、配置应用、策略应用，卡住超过 2 分钟写堆栈并上报。

## E 日志中心页面（沿用现有页面组件，不新造样式）
「日志」页改为标签页：
1. 运行问题（默认）：表格列 = 级别、问题、来源（主控/节点名/网页）、次数、首次、最近、状态；筛选来源、级别、未解决；点行开抽屉看详情、堆栈、请求编号，按钮「复制」「标记已解决」。侧栏「日志」有未解决 Error 时显示红点数字。空状态写「没有发现问题」。
2. 主控日志：读 `logs/master.log`，最近 1000 行，按级别/关键字/请求编号过滤，开启「实时刷新」，下载。接口 `GET /api/system/logs`（分页、限大小，只能读该目录固定文件名，不接受路径）。
3. 后台任务：每个任务的状态、上次完成、耗时、上次错误。
4. 操作记录（原审计日志）。
原 `/audit`、`/logs` 链接与参数继续可用。切标签要有未保存保护的地方不涉及。
手机宽度 390 可用。

## F 一键诊断包
「下载诊断包」按钮（设置或日志页右上），`GET /api/system/diagnostics.zip`，需管理员会话并写审计：版本/运行时间/Go 运行时统计、协程堆栈、后台任务状态、最近 5000 行主控日志、问题库最近 200 条、节点列表（在线、版本、revision/applied_rev、最近错误；不含令牌）、SQLite quick_check 与各表行数、迁移版本、设置项（敏感值 `***`）。总大小 ≤20MB，整体再过一遍脱敏。测试断言包内不含预置的密码、令牌、私钥、UUID。

## G 临时调试日志
设置里「日志级别」：信息 / 调试（30 分钟后自动恢复信息）。利用 logx 已有 LevelVar。

## H 前端错误边界
后台、门户、状态页根部加错误边界：显示「页面出错了」+ 错误编号 + 「刷新」「复制错误信息」，不白屏；动态分包加载失败（升级后旧页面）提示刷新。`window.onerror` 与 `unhandledrejection` 一并上报（去重）。zod 校验失败也上报接口路径（不含数据）。

## 验证
build/vet/`-race` 全过；web build/lint；新脚本 `scripts/dev/e2e-log1.sh`（加入 regress.sh）覆盖：制造 500 → 有编号且日志、问题库能查到；Agent 报错 → 离线后面板仍能看到；重建主控容器后日志还在；任务卡死注入 → 产生堆栈文件与问题记录；诊断包脱敏；旧 Agent（0.0.15）对新主控、新 Agent 对旧主控（0.0.18）都正常。
给出 1440 与 390 两种宽度、浅色与深色截图。

最后按 `## 完成情况` 格式报告，逐条对应 A–H。
