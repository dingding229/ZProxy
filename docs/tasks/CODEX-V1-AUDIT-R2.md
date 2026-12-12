# V1-AUDIT-R2-marker-20261212｜ZProxy v1.0.0 第二轮复审

**发布结论：主控 `e4be791`、Agent `e4be791` 均不建议发布；把 `perf2` 的 `8f8d7ab` 合入也不能解除阻断。** 最重要的反例有三个：

1. **同一份流量能因掉电重复扣费。** 新 checkpoint 已含该批流量，旧 WAL 却可能仍在；恢复时会再次追加，再给重复项分配新 seq。主控的 seq 去重挡不住。
2. **相同流量，仅因是否离线压缩，套餐扣费就不同。** `count_mode=max` 下，两次分别上行 100、下行 100 的采样，在线逐批扣 200，离线合并后只扣 100。这个问题不需要故障或并发就能成立。
3. **数据库恢复的“选定哪份库”没有一个同时约束服务和磁盘的提交点。** 新库已开放时，磁盘日志仍可能要求下次启动回滚；应急 CLI 还可能把一个正在正常执行的恢复当作上次崩溃来处理。

**审查边界。** 已核对 `w3` HEAD `e4be791c80aa98e3e94c338beac34ae2cf3f2c1f`、`w14` HEAD `8f8d7abb757c66b39d4c98e75d3a79eb2cb9d3fe`。`eb202f1..e4be791` 涉及 260 个文件；`perf2` 与 `int19` 的共同祖先是 `0597a4c`，故另用三点差分识别 `perf2` 自身的 16 个变更文件，**没有把分支尚未包含的主控提交误报为删除**。对照了 `TRAFFIC-V1`、上一轮报告、cross1/2/3、traffic 复审及性能复测报告。以下是源码和差分审查，没有运行 Git 写操作，没有修改文件，没有编译、构建、测试、执行安装脚本或接触密钥。已有报告中的实测不是本轮实测。

下文路径相对 `w3`；标为 **P** 的行号专指 `8f8d7ab` 提交，不指 `w14` 未提交内容。**没有审核 C-05 正在改写的单端口 UDP 实现。** “已修复”指上一轮所述故障路径在源码上已关闭，不等于对子系统整体签发验收。

## 一、上一轮 60 项逐条核对

### H01–H14

| 编号 | 判定 | 证据及复核结果 |
|---|---|---|
| H01 | 已修复 | `internal/master/store/user_batch.go:159–171,252–266`：批量加量和重置均在事务内从 `up` 读取实例周期，不再用模板周期写 usage。 |
| H02 | 已修复 | `internal/master/backup/backup_restore.go:214–245,296–326,339–349`；`internal/master/store/backup.go:580–596`：同步错误回滚仅撤销已成功的移动；回滚失败保留工作目录并标记不可用。**启动时重做回滚**另有 R2-05。 |
| H03 | 部分修复 | `internal/master/store/backup.go:429–450,504–511`；`internal/master/server/server.go:427–442`：两类会话在候选库清空并验证，内存缓存于开放前失效。但已通过鉴权、尚未完成的 HTTP 操作没有统一的恢复屏障，见 R2-06。 |
| H04 | 部分修复 | `internal/master/server/users_batch.go:145–184,1372–1428`：**已经拿到执行锁**的批次不会被恢复截断；但模板解析在锁外，拿锁后覆盖而不是比较原数据库代次。恢复前准备的操作仍可作用于新库，见 R2-06。 |
| H05 | 部分修复 | `internal/agent/traffic/split.go:287–323`；`internal/master/hub/session_dispatch.go:307–332`：新版不再截断计费数组后整批 ACK；最终 `Online` 未计入分包大小，且旧 Agent 的超限队头无法前进，见 R2-09、R2-15。 |
| H06 | 已修复 | `internal/agent/client/client.go:255–265,399–447`：采集和持久化已移到进程级循环，WS 断开不停止采样。保证从**完成采样**开始，不包括非正常退出前尚在内存中的最后一小段。 |
| H07 | 修法引入新问题 | `internal/agent/traffic/reporter.go:430–492,501–553,950–976,1036–1054`：每代文件和 flock 解决了父子覆盖同一 active 文件，但交接文件和接收方 checkpoint 之间没有幂等转移，见 R2-02。 |
| H08 | 已修复 | `internal/master/hub/hub.go:443–492,592–595,725–740`；`internal/master/hub/hub_state.go:125–151`：查库前捕获撤销代次，必要时复核，登记与撤销在同一锁下比较代次，旧握手不能替换新会话。 |
| H09 | 已修复 | `internal/master/store/nodes_update.go:279–291`；`internal/master/server/nodes.go:385–407`：事务比较动作修改前后的实际停用状态，处理层按切换通知，不再只等 `quota_exceeded` 翻转。 |
| H10 | 部分修复 | `internal/agent/upgrade/upgrader.go:432–459,506–529`：备份、替换或写观察状态返回错误时会中止；但先换正式二进制、后写事务状态，仍有掉电空档，见 R2-07。 |
| H11 | int19 已修复；P 部分修复 | `internal/core/router/tcp.go:160–206`：int19 将校验过的 IP 绑定到实际拨号。**P** `internal/core/router/tcp.go:167–185,188–231` 为恢复远端 DNS 功能，改为本地尽力核验、仍向代理传域名；不再误用下一跳 IP，但不能保证最终地址符合 CIDR 策略，见 R2-11。 |
| H12 | 已修复 | `internal/master/store/user_plans_usage.go:30–32,113–125`；`internal/master/store/user_plans.go:28–64,211–264`：先对最终实例统一校验，周期计算也不再无界处理坏值。批量**换套餐**是另一入口，见 R2-18。 |
| H13 | 部分修复 | `internal/master/hub/report_scope.go:221–297,389–419,536–566`；`internal/master/store/node_report_scopes.go:30–103`：已增加按节点持久化的授权集合；加载失败、首次下发、长期未改配置及在线态复用历史权限仍有缺口，见 R2-04。 |
| H14 | 已修复 | `internal/master/server/portal_auth.go:26–46`；`internal/master/server/portal.go:26–29`：在查库、bcrypt、失败计数和审计前同时限制用户名字符数与字节数，关闭了原来的大键放大路径。 |

### M01–M36

| 编号 | 判定 | 证据及复核结果 |
|---|---|---|
| M01 | 已修复 | `internal/master/auth/auth.go:418–455,465–520,554–564`：普通撤销有缓存代次，冷读回填复核；跨进程 `auth_epoch` 有轮询窗口，读失败走查库，不再把旧会话重填 30 秒。 |
| M02 | 已修复（同一数据库内） | `internal/master/auth/totp_service.go:431–459,516`；`internal/master/store/sessions.go:39–66`、`user_portal.go:146–174`：签发事务校验凭据版本与 TOTP 状态，门户还校验启用状态。跨恢复代次不同于改密，见 R2-06。 |
| M03 | 已修复 | `internal/master/auth/totp_service.go:164–212`：指纹不匹配保留管理员 TOTP；钩子失败不提交新指纹，需恢复密钥或显式重置，不再自动退回单因素。 |
| M04 | 已修复 | `internal/master/store/user_plans_usage.go:30–32,113–138,184–255`：单人编辑在事务里按传入字段更新，续期也在写事务内重读；SQLite 使用 immediate 事务，见 `internal/master/store/store.go:154–157`。 |
| M05 | 部分修复 | `internal/master/store/user_plans_usage.go:128–146,245–266,333–354`；`internal/master/store/user_plans.go:684–717`：开通、编辑、续期和加量有事务内 revision 与提交后回退值。`user_plans_usage.go:429–456` 的停用/启用仍是先提交，再用请求上下文读回和失效，见 R2-17。 |
| M06 | 已修复 | `internal/master/store/user_plans_usage.go:249–255`、`internal/master/store/user_batch.go:118–125`：单人和批量续期在提交后均使在线 IP 限额缓存失效。 |
| M07 | 已修复 | `internal/master/store/traffic.go:123–158`：时区直接读数据库，只以 `tzGen` 决定能否回填，不再从另一层尚未清理的设置缓存取值。 |
| M08 | 部分修复 | `internal/master/server/settings.go:270–272,566–581`：普通设置请求已串行；`config_history_handlers_system.go:341–371` 的历史回滚和 `server.go:647–699` 的恢复重载不走同一锁，见 R2-16。 |
| M09 | 部分修复 | `internal/master/hub/v9b_online_ip.go:496–539` 已串行广播并跟踪节点 ACK；`internal/agent/manager/v9b_online_ip.go:16–34,120–126` 在 Snell 真正应用前就推进可报告版本，见 R2-14。 |
| M10 | 已修复 | `internal/master/alerts/channels_rules.go:239–266`；`internal/master/server/sub_leak.go:109–140`：两处都在重建前捕获版本，在回填时复核，原来的失效后旧结果覆盖路径已关闭。 |
| M11 | 部分修复 | `internal/master/store/user_batch_idempotency.go:69–114,151–164`；`internal/master/server/users_batch.go:1382–1395`：先查持久化凭据，容量满拒绝，不再提前驱逐。但超期仍会重新执行，界面却无条件保证同 ID 不会重复，见 R2-19。 |
| M12 | 已修复 | `internal/master/store/user_plans_usage.go:298–318`、`user_batch.go:25–36`、`node_quota.go:607–617`；`internal/master/plans/service.go:383–389`：原报告涉及的个人/批量追加额度及节点校准加法已有限制或饱和运算。 |
| M13 | 已修复 | `internal/master/store/user_plans.go:568–578`：创建实例直接拒绝未来的 `starts_at`，没有“尚未开始但已 active”的窗口。 |
| M14 | 已修复 | `internal/master/store/traffic.go:453–459,497–511`；`internal/master/hub/session_dispatch.go:410–429,449–451`：核心账、网卡快照、出站统计、规则命中、seq 共用一次提交，失败不 ACK。 |
| M15 | 部分修复 | `internal/master/hub/session_dispatch.go:342–356` 保留过旧样本时间；但 Agent 压缩改变样本语义，主控选套餐也仍使用可变的当前条款。见 R2-03。 |
| M16 | 部分修复 | `internal/master/store/node_quota.go:398–429,591–628`：能记录分时快照、标注部分不可分摊数据并逐周期归档；**已经归档**的周期不会随之后到达的合法补报调整，见 R2-10。 |
| M17 | 部分修复 | `internal/master/backup/remote_ops.go:166–181,325–345` 两端密文限额一致；`backup_create.go:180–190,263–280` 给出不可在线恢复警告，但不保护上一份可恢复备份，列表也丢失标志，见 R2-12。 |
| M18 | 部分修复 | `internal/master/store/backup.go:202–235,279–315,317–362`：增加关键列、索引、外键与只读查询；清单未覆盖本轮新增的 00050–00052 关键结构，见 R2-13。 |
| M19 | 部分修复 | `internal/master/hub/hub.go:549–567`；`session_dispatch.go:530–595`：hello 不再直接成功，加入任务 ID 和阶段；但未知阶段被当成成功，确认也未与执行进程绑定，终态还可能丢失，见 R2-08。 |
| M20 | 部分修复 | `internal/agent/manager/manager.go:407–421`；`internal/master/hub/config_sync.go:69–91,418–437`：失败不再覆盖 applied revision，已识别临时错误会重试。未命中字符串清单的错误一律视为永久；保存 `applied.json` 失败仍能回成功，见 R2-20。 |
| M21 | 已修复 | `internal/core/proto/ss2022/ss2022.go:415–421`、`chacha20.go:175–183`：取消回调捕获不再重新赋值的原始连接，原接口变量竞态已消除。 |
| M22 | int19 已修复原故障；P 新实现未审 | `internal/core/proto/socks5/socks5.go:57–81,136–145,710–735`；`internal/agent/manager/ipblock.go:464–477`：int19 已把 UDP 中继端口纳入防护放行范围。**此结论不是对 C-05 放行范围或单端口重写的验收。** |
| M23 | 已修复（int19） | `internal/core/proto/socks5/socks5.go:526–550`：先校验报文，再锁定来源 IP 和端口，后续其他端点不能改写回包地址。P 的新复用路径按要求未审。 |
| M24 | int19 部分修复；P 已修复原故障 | int19 `internal/core/router/tcp.go:424–449`、`internal/agent/shadowtls/server.go:389–417` 有界排空仍是固定截止，可截断活跃反向流。P `internal/core/router/tcp.go:390–395,478–513` 和 `internal/agent/shadowtls/server.go:410–455` 改按最近活动续期。 |
| M25 | 两个版本均部分修复 | 普通路径已按拨号结果应答；需要嗅探时仍通过 `OnBeforeSniff` 先回成功。P `internal/core/router/tcp.go:87–105,313–326` 先检查已知原目标，缩小但没有消除提前成功的范围；P `internal/core/proto/socks5/socks5.go:768–792` 补上应答写超时。 |
| M26 | int19 已修复原分支；P 重新出现缺口 | int19 `internal/core/router/access_rules.go:116–123`、`tcp.go:256–324` 保留原目标并对域名规则启用嗅探。P `access_rules.go:119–123` 对已是域名的目标再次跳过纯域名规则嗅探；`tcp.go:313–319` 又按端口提前退出。见 R2-11。 |
| M27 | 已修复原故障 | `internal/agent/manager/portguard.go:99–142,318–342,465–487,534–542,593–611`：关闭/放宽失败有数据盘及运行时 safe-off 标记，确认落盘失败报告 error。仅 `/run` 标记成功时，**只保证同次开机**，代码已明确区分。 |
| M28 | 部分修复 | `internal/agent/nft/nft.go:153–171`：首次空期望会查内核残留链；但查询的任何错误都被记为“已对账”，包括临时超时或权限故障，见 R2-21。 |
| M29 | int19 部分修复；P 修复已知饥饿路径 | int19 `internal/core/router/limiter.go:135–214` 引入预约退还和重新核算，但大请求被唤醒时仍可丢等待进度。P `internal/core/router/limiter.go:161–218` 按 burst 分片，避免整次请求在唤醒后重新开始。 |
| M30 | 部分修复 | `internal/agent/traffic/reporter.go:163–170,613–620` 区分可恢复 I/O 降级；但 `:1112–1119,1173–1186,1223–1243,1292–1302` 仍有忽略持久化错误却推进状态的分支。见 R2-01、R2-22。 |
| M31 | 修法引入新问题 | 确实增加 `internal/master/backup/journal.go:126–149` 和启动恢复，但在线换库、启动重做、应急 CLI 之间没有共同的排他与提交协议。见 R2-05。 |
| M32 | 已修复正常首装路径 | `internal/master/auth/auth.go:131–155,196–218`；`README.md:43–44`：随机密码通过受限文件领取，不再要求从脱敏日志读密码。首次写文件失败的边界见 R2-24。 |
| M33 | 已修复 | `web/src/api/auth.ts:178–193`；`web/src/components/AppLayout.tsx:259–279`：网络或服务错误不再无条件清登录态并提示“已退出”。 |
| M34 | 已修复所报日志路径 | `deploy/docker/nginx.conf.template:24–40`；`scripts/proxy/nginx.conf:19–37`：使用无查询串的 URI，并对订阅路径、Referer 进行独立脱敏；不是仅依赖 Go 层脱敏。 |
| M35 | 已修复 | `internal/agent/manager/iplist.go:54–92`：带令牌的名单客户端下载前安装严格同源重定向检查，拒绝 HTTPS 降级。 |
| M36 | 部分修复 | `internal/master/install/install-agent.sh.tmpl:270–331,365–367` 有 Ed25519 校验及大小检查；但 `install.go:35–52` 把无公钥和解析错误都转换成空列表，模板自动跳过验签，见 R2-23。 |

### L01–L10

| 编号 | 判定 | 证据及复核结果 |
|---|---|---|
| L01 | 已修复原路径 | `internal/core/outbound/direct/direct.go:143–152,273–285,315–345`：读写缓存都核对配置代次，满载按预算扫描并批量淘汰。 |
| L02 | 已修复 | `internal/master/server/login_audit_throttle.go:73–101,118–137`：现有键直接命中；新增键才做固定预算清理，不再每请求全表扫描。 |
| L03 | 已修复 | `internal/core/router/tcp.go:398–422,448–480`：在连接级取得 `Counter`，首包与双向复制复用。P 的空闲缓冲是另一个问题，见 R2-25。 |
| L04 | 已修复 | `web/src/status/main.ts:699–704,734–744`；`web/src/status/poller.ts:83–108`：请求有 10 秒截止，完成或失败都释放状态，手动重试有独立处理。 |
| L05 | 已修复 | `web/src/components/nodes/NodeLogsPanel.tsx:264–268`：可见日志集合变化时同步裁剪 `expandedIds`。 |
| L06 | 已修复原路径 | `internal/agent/snell/audit_uid.go:145–158,165–192`；`audit_controller.go:159–175`：落盘失败撤销分配/回收；旧代理清理且 nft 同步成功后才回收槽位。 |
| L07 | 已修复 | `internal/agent/upgrade/upgrader.go:207–224`：解析版本字段后精确比较，不再做子串匹配。 |
| L08 | 已修复 | `internal/master/store/ip_lists.go:849–865`：持久化更新在数据库端按数值只增不减，后完成的旧写不能覆盖较新水位。 |
| L09 | 已修复 | `internal/master/backup/remote_s3.go:186–194,251–269`：限定目录层级，检测缺失/重复 continuation 或页数截断，未完整列举时返回错误，不用于保留清理。 |
| L10 | 已修复 | `internal/master/server/portal_auth.go:62–75,187–197`：数据库错误与未找到分开，存储故障不计作错误密码。 |

## 二、本轮发现及尚未关闭的发布风险

以下“确定”表示可以从控制流、事务边界或算式直接推出；没有将静态推断写成已复现结果。

### 高

| 编号 | 文件:行号 | 触发条件与后果 | 修复建议 | 置信度 |
|---|---|---|---|---|
| R2-01 | `internal/agent/traffic/reporter.go:1246–1267,1280–1302,326–353`；`spool.go:247–282` | **checkpoint 可与旧 WAL 重复重放。** checkpoint 已原子替换、旧 WAL 尚未删除时退出，或删除失败。恢复从新 checkpoint 开始，把旧 WAL 的 `add` 再追加一次；相同 seq 在整理队列时可被改成新 seq，从而再次入账。并非简单的“重发同 seq”。 | checkpoint 记录已包含的日志代次和 LSN；恢复只重放更晚记录。切换日志段并同步目录，禁止用重新编号修复重复身份。 | 确定 |
| R2-02 | `internal/agent/traffic/reporter.go:486–495,511–553,697–699,757–765,959–975` | **handoff 接管不是一次性事务。** 接收方保存自身 checkpoint 后、删除源文件前退出，下一代会同时读到两份。`Unsent` 尾批再次取得新 seq；已编号的重复项也可能被重新编号。反过来，接管在内存生效而保存失败时，下一次扫描还可重复导入。 | 每次交接赋不可变 transfer ID，在接收 checkpoint 中原子保存“已接管 ID + 数据”；源文件此后可以安全重复读取或删除。保留原始批次身份至主控。 | 确定 |
| R2-03 | `internal/agent/traffic/split.go:518–525,543–579,598–601`；`internal/master/store/user_plans.go:297–325`、`user_plans_usage.go:851–880,917–927` | **队列压缩改变计费结果和历史归属。** 除前述 `max(100,0)+max(0,100) ≠ max(100,100)` 外，逐条取整倍率也不可任意合并。压缩用最早时间代表整桶，严重积压时可跨天；主控再用当前倍率、优先级、入站关联给历史样本扣费。哪怕旧套餐没有删除，只改倍率也会算错。 | 明确定义最小计费单元；只合并相同结算周期和生效条款、且可加的数据。保存版本化套餐条款及关联历史。把“在线逐条结果＝离线恢复结果”作为会计不变量。 | 确定 |
| R2-04 | `internal/master/hub/report_scope.go:169–191,230–256,344–385,399–415,536–561,648–655`；`config_sync.go:140–158,229–238`；`session_dispatch.go:339–340,410–449` | **授权加载失败既可能放行，也可能永久吞掉合法尾账。** 完全无法加载时，过滤函数直接返回，调用方继续处理原报告；只有一半来源加载成功时，又可能把未查到历史的合法条目过滤后整批 ACK。首次配置下发没有像后续下发那样记录 pending；ACK 缺快照时按当前 DB 重建，且未核对重建版本。历史集合还同时用于实时在线报告。 | 授权校验返回“允许／确定越权／暂不可判定”；最后一类不提交、不 ACK。首次和后续下发均记录确切快照。按**采样时刻**核对授权区间；实时在线态只接受当前授权。 | 确定 |
| R2-05 | `internal/master/backup/backup_restore.go:214–245,329–359`；`store/backup.go:504–521`；`backup/journal.go:169–208,222–231`；`cmd/master/main.go:182–196` | **恢复 journal 与服务可见性不同步。** 新库先开放再写 `committed`，写失败仍继续清理并返回成功。此时退出可回滚已经对外接受写入的新库。启动回滚时只要发现 stash 主库就先删目标 WAL，即使原 WAL 尚未被暂存；若已还原主库、还原侧文件或删日志前再次退出，重做也可能拒绝继续。更直接的是，在线运行的应急 CLI 会调用同一 `RecoverPendingRestore`，没有跨进程锁区分“恢复活跃”与“上一进程已死”。 | 使用跨进程恢复锁；CLI 遇到活跃恢复应拒绝打开库。先持久提交再开服务；回滚按每个文件的所有权和已完成阶段可重复执行。提交日志失败不能报成功。 | 确定；旧 WAL 含未 checkpoint 事务时才会造成该分支的数据损失 |
| R2-06 | `internal/master/server/auth.go:60–90`、`users_batch.go:1372–1399,1415–1428`、`server.go:422–445`；`internal/master/store/user_portal.go:146–174` | **请求鉴权与跨库写入未绑定。** 批次在锁外从旧库解析模板，拿锁后用新代次覆盖旧值，即可把旧身份和模板用于新库。普通写请求没有这把执行锁。类似地，旧库完成密码校验后，若恢复库恰有相同用户 ID、凭据版本和 TOTP 开关，单纯比较凭据版本不能区分两个数据库。 | 请求鉴权时捕获数据库代次；获取写屏障后代次不同必须重新鉴权、重新解析。恢复前停止接收并排空写请求、登录签发和批次；恢复接口本身单独处理。 | 确定存在交错；具体影响取决于两库 ID 是否重合 |
| R2-07 | `internal/agent/upgrade/upgrader.go:432–458,506–529`；`transaction.go:119–132,254–274` | **升级仍不是可掉电恢复的安装事务。** 文件替换成功至 `MarkUnconfirmed` 之间退出，下次启动找不到本次观察状态。另有两处持久性问题：同盘 rename 后 chmod 仍可返回错误，此时正式文件其实已经变更；备用文件和正式文件 rename 没有对应的目录同步保证。 | 替换前写入含旧/新摘要、正式路径和阶段的安装 journal；启动按摘要完成或回滚。区分“未替换”和“替换后后处理失败”，同步相关目录。 | 确定 |
| R2-08 | `cmd/agent/main.go:392–405`；`internal/agent/upgrade/transaction.go:95–109,127–132,242–251`；`internal/master/hub/session_dispatch.go:530–566` | **旧进程可以确认新进程的升级。** 定时器从本进程启动计时，到期后读取共享状态，只检查 `unconfirmed`，不核对自己是否是目标版本、目标代次或已稳定运行满本次窗口。旧进程在排空中跨过自己的定时器即可提前关闭回滚保护。主控按 ID 分支只核对 node ID，不校验版本；未知非空 phase 也走“旧版成功”。 | 确认须绑定 upgrade ID、运行二进制摘要和新进程代次，并以本次安装/就绪时间起算。未知非空 phase 拒绝；仅空 phase 兼容旧协议。 | 确定 |
| R2-09 | `internal/agent/traffic/split.go:287–305`、`spool.go:72–84`；`internal/agent/client/session.go:766–783`；`internal/master/hub/hub.go:526` | **量大小的是一个包，发出去的是另一个包。** 拆分时用 `toWireReport(nil)`，发送时再附完整在线用户/IP。最终消息超过 1 MiB 时，主控在 WS 读取层就拒绝，业务层没有机会回 NACK；在线集合保持较大时，同一计费队头可反复阻塞。 | 分离即时在线态和可靠计费消息，或对最终编码后的完整 Envelope 做硬预算；超出时优先分开发在线数据，不牺牲计费队列。 | 确定存在尺寸缺口；出现规模应以实际配置压测 |
| R2-10 | `internal/master/store/node_quota.go:400–428,598–625`；`internal/master/hub/session_dispatch.go:410–435` | **迟到的网卡快照可以修正日账，但修不回已封的月账。** 例如月底节点离线、主控先归档、节点次日补报。历史日账增加，而 `node_quota_periods` 已用 `ON CONFLICT … DO NOTHING` 固定；同一历史周期的两个页面可永久给出不同用量。 | 对受补报影响的已归档周期重算，或追加带 seq 的可审计调整分录；归档保留当时计量方式和校准值。 | 确定 |
| R2-11 | **P** `internal/core/router/tcp.go:167–231,303–326`、`access_rules.go:116–123` | **perf2 解决远端解析兼容性时重新放松了访问控制。** 代理出站本地 DNS 失败按不匹配继续，本地成功也不把核验地址绑定到远端实际连接；纯域名规则在目标已经是域名时又不一定比较应用层身份。固定按端口跳过嗅探还会压过显式协议规则。 | 把“远端 DNS 兼容”和“严格目的地址控制”做成显式、可解释的两种模式；严格模式无法验证就拒绝。端口启发式不得覆盖管理员显式安全规则。 | 确定；**仅候选分支，不应归咎于 int19** |

### 中

| 编号 | 文件:行号 | 触发条件与后果 | 修复建议 | 置信度 |
|---|---|---|---|---|
| R2-12 | `internal/master/backup/backup_create.go:62–82,180–190,263–280`；`backup.go:437–461`；`remote_ops.go:150–173` | 超出在线恢复上限的快照仍计作成功，自动保留逻辑仍删除更旧快照。连续大备份可能挤掉最后一个**本系统可在线恢复**的版本。可恢复性只在创建响应中计算，重新列文件时丢失；远端密文限额也不能证明解压后符合限制。 | 持久保存备份元数据，按恢复方式分别标注。保留清理至少保护最后一个可恢复且已验证的版本。 | 确定 |
| R2-13 | `internal/master/store/backup.go:202–231,348–362`；`migrations/sqlite/00050_traffic_v1.sql:1–5`、`00051_user_batch_idempotency.sql:1–15`、`00052_node_report_scopes.sql:1–29` | 自报已迁移到 52、但缺少 `unapportioned`、持久化幂等表或 scope 表的候选库没有针对这些对象的恢复前验证。上线后才表现为网卡入账、批量操作或历史授权失败。 | 从最新迁移生成关键结构清单，并对 49–52 对应生产查询逐项做候选库检查。 | 确定 |
| R2-14 | `internal/agent/manager/v9b_online_ip.go:16–34,120–126`；`internal/agent/client/session.go:830–843,885–890`；`internal/master/hub/v9b_online_ip.go:519–538` | Snell nft 应用失败只告警，但上报所用 revision 已更新，主控可能停止重发。反方向，空闲节点即便已成功应用，也可能因无在线用户而不发带 revision 的确认，主控在之后的重算中反复推送。 | ACK 表示**所有适用执行器均已生效**；只要 revision 变化，即使用户列表为空也发送一次确认。 | 确定 |
| R2-15 | `internal/master/hub/session_dispatch.go:307–332`；`internal/agent/traffic/reporter.go:564–597,893–945,1023–1052`；`cmd/agent/main.go:349–359` | 旧 Agent 的超限队头只会收到普通 error，没有可执行的重分包动作，因而后续正常批次也不能入账。降级时只导出当时的队列；排空的新尾批仍是旧版不认识的 handoff，自动回滚也不等于执行了显式导出。 | 发布前提供明确的兼容/迁移路径：旧序号整体原子导入，或强制清空并核验积压后才允许降级。不要把正常小报告互通写成任意积压无损兼容。 | 确定 |
| R2-16 | `internal/master/server/settings.go:270–272,566–581`、`config_history_handlers_system.go:341–375`、`server.go:647–699` | 普通 PUT、历史设置回滚、整库恢复都能发布可信代理和后台路径，但只有第一条持 `settingsMu`。交错后数据库与运行态可不同。 | 三种入口共用同一个带提交版本的发布函数；旧版本不得覆盖较新快照。 | 确定 |
| R2-17 | `internal/master/store/user_plans_usage.go:429–456` | 单人手动停用/启用先写状态，再用原请求读实例、查节点，最后才失效缓存。客户端断开或读回失败，数据库已经改变，但响应为失败且节点/在线 IP 可能仍按旧值。 | 与续期采用同一事务模板：提交前取得影响范围并 bump revision，提交后独立失效，读回失败返回已提交结果。 | 确定 |
| R2-18 | `internal/master/store/user_batch.go:322–338,391–426`；`internal/master/store/user_plans.go:60,612–628` | 批量换套餐且不保留旧有效期时，按模板天数直接算新到期日，未执行单人开通已有的 2100 年上界检查。合法的长时长模板即可造出单人路径拒绝的实例。 | 创建、换套餐、续期共用一个返回错误的到期计算函数，并在事务内校验最终实例。 | 确定 |
| R2-19 | `internal/master/store/user_batch_idempotency.go:69–88,151–177`；`web/src/pages/users/UserBatchDialog.tsx:332–336,367–386` | 网络结果不明后，页面可在十分钟 TTL 过后仍提示“同一 ID 重试不会重复执行”。服务端此时把它当成新请求；加量、续期可以再执行一次。 | 区分只读“查结果”和“重新执行”；过期时提示人工核账，不要把过期凭据自动升级成新写操作。 | 确定 |
| R2-20 | `internal/master/hub/config_sync.go:69–91,418–437`；`internal/agent/manager/manager.go:407–421` | 暂时性故障只要不命中英文字符串清单，就会被分类成永久错误。另一个方向，运行时应用成功但保存 `applied.json` 失败，仍报告 OK；若随后离线重启，恢复的是旧配置。 | 使用结构化错误类型；不确定的失败保守退避重试。区分“运行态成功”和“可重启恢复成功”，后者应能单独重试。 | 确定 |
| R2-21 | `internal/agent/nft/nft.go:153–171` | 首次探测 Hysteria2 残留链时，链不存在、超时、无权限或 nft 暂不可用走同一成功分支。权限恢复后不再探测，旧跳转可继续影响端口复用。 | 仅明确的“不存在”记为已对账；其他错误保留待办并退避重试。 | 确定 |
| R2-22 | `internal/agent/traffic/reporter.go:1112–1123,1173–1186,1223–1243` | ACK 处理丢弃接管错误，只要 `adopted>0` 即返回成功；不可拆队头的隔离文件即使写失败也会返回路径并弹出队头。磁盘紧张时，“已接管/已隔离”不一定有可恢复文件。 | 持久化成功后才推进队列；区分“写入成功”“失败待重试”“已人工丢弃”，禁止只凭文件名认定成功。 | 确定 |
| R2-23 | `internal/master/install/install.go:35–52,80–87`；`install-agent.sh.tmpl:275–289,322–331` | 安装器渲染把发布公钥解析失败和无公钥都变成“没有 key”，脚本自动跳过验签，不要求显式跳过。**不是说正常注入公钥的发布包一定有问题**，而是错误打包没有在使用端失败关闭。 | 非开发构建缺少可解析的公钥时拒绝生成安装脚本；把“验签失败”“无公钥”和“显式开发豁免”分开。 | 确定 |
| R2-24 | `internal/master/auth/auth.go:168–210` | 首装先提交管理员，再写一次性密码文件。文件写失败或中途退出后，库中已有管理员，下次启动不会补发文件，首装退化为人工重置密码。 | 设计可幂等领取流程；明确检测“有初始化账户、无可领取凭据”的未完成状态，保留人工重置提示。 | 确定 |
| R2-25 | **P** `internal/core/router/tcp_read_unix.go:67–88,108–122` | 活跃 TCP 流转为长时间静默时，缓冲区是在下一次阻塞 `Read` **返回之后**才按等待时间归还；如果一直无数据，整个静默期仍持有 32 KiB。每个进入此状态的方向都可能持一份，与“静默零缓冲”目标不符。 | 进入可能长期阻塞的等待前归还，或用可读性通知再借缓冲。性能验收应测“大块发送后转静默”，而非仅测刚建立的静默连接。 | 确定持有路径；RSS 影响待目标服务器实测 |

### 低

| 编号 | 文件:行号 | 触发条件与后果 | 修复建议 | 置信度 |
|---|---|---|---|---|
| R2-26 | `internal/master/store/user_plans_usage.go:128–136`；`internal/master/server/plans_user.go:205–213`、`users.go:67–77` | 编辑套餐时 store 事务已经 bump 落地节点，处理层又经 `applyChange` 对相同节点 bump 一次。一项修改产生多余 revision 和数据库写入，影响配置历史的可解释性。 | 区分“影响范围已 bump，只发通知”和“仍需 bump”；中转节点单独纳入同一变更集合。 | 确定 |
| R2-27 | `internal/agent/traffic/spool.go:204–228` | 新建 WAL 只 `Sync` 文件，未同步父目录。进程被杀与宿主机突然掉电不同：后者在部分文件系统上不能仅凭文件 fsync 保证新目录项可恢复。 | 首次创建 WAL、切换日志段和删除旧段时同步父目录，并纳入 R2-01 的同一恢复协议。 | 待验证：在发布所支持的文件系统上做断电恢复验证；源码确定缺少目录同步 |
| R2-28 | `internal/master/hub/report_scope.go:243–256,344–365,545–549` | 一次授权未命中可能同时触发整节点配置重建和历史集合读取；刷新只在单份报告内去重。多个连续的过期或错误报告仍可反复走昂贵路径。 | 单节点合并并限频刷新；可信的“不属于此版配置”可按 revision 做短期负缓存。不能以此代替 R2-04 的正确授权判断。 | 确定路径；实际 CPU/SQL 开销待测 |

## 三、发布决定与验收门槛

| 发布对象 | 决定 | 阻断项 |
|---|---|---|
| **主控 `e4be791`** | **不发布 v1.0.0** | 授权不确定时仍可能入账或整批 ACK（R2-04）；数据库恢复提交点、CLI 互斥和请求代次不闭合（R2-05、06）；历史套餐与已归档节点额度可错账（R2-03、10）。 |
| **Agent `e4be791`** | **不发布 v1.0.0** | WAL 与 handoff 可重复入账（R2-01、02）；压缩会改变扣费（R2-03）；正式二进制与升级状态的掉电窗口、旧进程提前确认（R2-07、08）。发布前还应关闭最终帧尺寸缺口或给出可执行的容量约束（R2-09）。 |
| **候选内核 `8f8d7ab`** | **不整体合入后直接发布** | C-03 的应答写超时/解包、C-06 的活动续期排空值得保留；但 H11/M26 的严格策略语义发生倒退（R2-11），且静默缓冲目标需要按真实负载复测（R2-25）。C-05 新实现未验收。 |

建议下一轮只验收三组可判定的结果：**同一流量轨迹经在线、离线压缩和任意掉电点重启后，所有账本逐项相同；恢复在任意阶段被打断两次仍只得到一份确定的数据库且旧请求不能写新库；升级只能由匹配任务的新进程在完整观察期后确认。** 这三组没有通过前，正常路径的全量回归或平均性能改善都不能替代发布验收。
