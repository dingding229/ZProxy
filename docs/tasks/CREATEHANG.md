# CREATEHANG：添加节点偶发卡住

工作区：/Volumes/SSD/项目/ZProxy/.wt/w46（分支 nodewait，NODEWAIT 已提交为 164f23f，在其上继续）。

## 现象
用户反馈「添加节点的时候有时候会卡住」，偶发。规划者读代码找到以下嫌疑点，均未实证，请先复现定位再改：
- A. 前端：`web/src/api/http.ts` 的 fetch 没有超时；CreateNodeDialog 在 `createNode.isPending` 时 `closeable=false` 且取消按钮禁用。请求一旦挂起（反代/CDN 连接失效、后端等锁），弹窗就永远停在「创建中…」，关不掉也取消不了。
- B. 后端写锁：SQLite 单写者，`busy_timeout(15000)`、`_txlock=immediate`、`synchronous(FULL)`、连接池 4。handleCreateNode 依次做多次独立写（创建、UpdateNodeQuota、EvaluateNodeQuota、审计），每次都可能等锁最长 15 秒。需找出哪些后台任务长时间持有写事务或占满连接（流量入库、日汇总、保留期清理、VACUUM INTO 备份、访问日志/事件清理等）。
- C. IP 库懒加载：返回前 toNodeDTO → nodeEffectiveCountryCode → ipgeo.ensureLoaded 在请求内同步解压约百 MB 数据并解析 CSV，重启后或加载失败每 60 秒重试时，请求都会等它。EvaluateNodeQuota 等是否有类似的同步重活一并查。
- D. 其他：IP 名单/端口守卫管理器的锁是否在推送或网络 IO 期间被持有，从而阻塞 toNodeDTO 的 LiveState、hub.Status 等调用。

## 要求
1. 先复现和计时：在测试服务器的 zproxy- 容器里，准备较大的数据库（多节点、多用户、较多流量/连接记录），在后台任务、备份、IP 库冷加载期间反复 POST /api/nodes，记录 P50/P99/最大耗时，并用 goroutine/block profile 或分段计时说明时间花在哪。报告写清哪些嫌疑被证实、哪些被排除。
2. 后端按证据修，原则：
   - 创建节点合并为一个事务（节点、配额、历史、审计），避免多次排队等锁和「节点已建但返回失败」的半完成状态。
   - 后台长写事务拆成小批并在批间让出；读多的后台任务不占满连接池。
   - IP 库在主控启动后后台预热；未加载完时创建/列表接口不等待，地区先返回空，加载后正常显示。不要改 ipgeo 的查询逻辑和数据源（w47 正在改），这里只动加载时机的调用方式，尽量小，改动文件在报告里列出以便合并。
   - 创建接口整体设上限（例如 10 秒），超时返回明确错误而不是一直挂着。
   - 慢请求日志：单次 API 超过 3 秒记 WARN（method、path、duration、request_id），方便以后定位。
3. 前端：
   - 创建请求超时 20 秒；超时或网络错误时恢复按钮并提示。创建中允许点「取消/关闭」，会中止请求。
   - 中止/超时后节点可能其实已创建：刷新节点列表；提示「请求超时，节点可能已创建，请先在列表中确认」，避免用户重试撞名。不要自动重试 POST。
   - 通用 http 封装支持可选超时，默认行为不变，不给其他长耗时接口（备份、升级、IP 库更新等）加默认超时。
4. 测试：后端持锁时创建能在上限内返回且不留半成品；单事务回滚；IP 库加载中不阻塞；并发创建；`-race`。前端：超时、取消、重试。UI 冒烟：拦截 POST 挂起 → 可取消 → 可再次创建。
5. CHANGELOG「### 修复」加一条。不写版本号，不改 package.json。

## 验收（都在测试服务器上通过脚本执行）
- `go.sh vet/build`、相关包 `-race` 测试、`web.sh run lint`、`run build`、`node --test tests/*.test.mjs`
- 修复前后同一压测的耗时对比表
- 构建 e2e-ui 镜像后 `regress.sh ui` 通过

不要提交 git；不改 wire/core/00001_init.sql。其他会话同时在 w47–w53 工作，只动 w46。测试服务器负载较高，压测控制规模，只用 zproxy- 前缀容器，用完清理。按 AGENTS.md 格式交付报告。
