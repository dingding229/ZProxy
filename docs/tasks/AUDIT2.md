# AUDIT2：第三轮全方位审核修复

工作目录 `.wt/w8`（分支 audit2，基于 int19）。只在测试服务器编译/测试；不提交；不改 wire/core 契约文件。
每项先写能复现的失败测试，再修。AUDIT1（agent 的 snell/nft/manager/upgrade/xout、master 的 plans 等）由另一会话在 `.wt/w7` 做，本单不要碰那些文件。

## H1 长下载 / 长上传满 5 分钟被切断（最重要）
`internal/core/router/tcp.go` 的 `copyDirection` 对两个方向各自设 5 分钟读超时。只下载不上传的连接（HTTP/1.1 大文件、直播拉流）
上行 5 分钟没有应用数据即 timeout → `closeBoth()`，正在传输的下行被一起切断。所有协议都受影响。
修法：按整条连接判断空闲。两个方向共用一个最近活动时间（读到或写出字节就更新），由一个看门狗（time.AfterFunc，连接结束必须 Stop）
在 **双向** 都空闲 tcpTimeout 后才 closeBoth。删掉 copyDirection 里的读超时轮询：不可用“读超时后重试”实现，
SS2022/xray 的分块读中途超时会丢数据错位。写方向的长阻塞同样由看门狗兜底（写不动 = 无活动）。写成功须按每次 Write 更新活动时间。
注意 sniff 阶段设置的 deadline 在进入转发前必须清零（含 xray linkConn 的 readDeadline）。半关闭语义保持不变。
测试（tcpTimeout 调小）：仅下行持续有数据 > 3 倍超时不断；仅上行同理；双向静默按时断；写端不读时按时断；
覆盖普通 TCP、linkConn(underlying=nil)、anytls stream。

## H2 AnyTLS：一个不收数据的客户端可卡住整个会话，并卡住节点配置更新
`proto/anytls/session.go`：`writeFrame` 无写超时且持 `writeMu`；`Close()`/撤权告警都要先等 `writeMu`，
而 `Tracker.Kill*/KillUsersNotIn` 在调用方 goroutine 里同步串行 Close，上层持有 manager 锁 → 一个卡死客户端能拖住配置应用，且被停用的用户断不开。
另外 `Close()` 的 2s deadline 在拿锁前就计算，等锁超过 2s 后对 TLS 连接设过期写超时，会永久损坏 TLS，**同会话其他流全部断开**。
修法：
1. 流的写 deadline 不再作用到共享 TLS 连接上；会话层每帧写入用统一的、拿到锁之后才起算的写超时（60s），超时视为会话已死 → closeAll 整个会话。
2. 流 Close 不得阻塞：FIN 异步发送（限量，不得每流无限起 goroutine；会话结束必须退出）；流 SetWriteDeadline 到期时该流 Write 返回超时。
3. 用户撤权 / KillByIP：不等写锁，最多 2s 发告警，之后必定 closeAll（底层 conn.Close 可打断阻塞写）。
4. `Tracker.Kill*`：关闭动作并发执行且总等待有上限（例如 2s），单个连接卡住不影响其余与调用方。
测试：客户端停止读取时，Kill/UpdateUsers 在 3s 内返回且会话断开；慢连接上关一条流不影响另一条流。

## H3 一张证书出错，整台节点的配置都下发不了
`internal/master/configbuild/configbuild.go`：任一入站的证书解析失败就整体返回错误，导致停用用户、到期断流等也不再下发到该节点。
修法：只跳过出错的入站，其余照常生成；跳过时记 Error 日志、写去重事件，并在节点的配置应用结果/入站状态中能看到原因。
数据库读失败仍整体返回错误。注意：不要把“暂时解析失败”误当成用户删除入站去清理统计。

## M1 连接数耗尽时 accept 循环空转
anytls、ss2022、ss2022 chacha20、socks5、shadowtls 五处 `Accept` 出错后立即 `continue`。文件句柄耗尽（EMFILE）时 CPU 100% 并刷爆日志。
提取公共退避（5ms 起翻倍至 1s，成功后归零，可被关闭打断），日志限频为每 10s 一条 Warn（anytls 现在是 Debug，也改 Warn）。

## M2 停用用户时正在拨号的连接会漏网
`HandleTCP` 在拨号成功后才登记到 Tracker；拨号期间（最多 10s）用户被停用，连接随后仍建立并一直存活。
修法：拨号前登记（closeFn 取消拨号 ctx 并关闭 conn），失败时注销；失败连接不得进访问日志、不得改变在线统计语义。

## M3 UDP 小项
1. `seenAccessHit` 无上限 → 上限 1024，满则 clear。
2. socks5 `ReadPacket` 每包分配约 64KB → 复用会话级缓冲（单读者）。
3. 出站建立失败时每个包都重试拨号 → 同一出站失败后 3s 内直接丢包。
4. socks5 来源地址 `.Unmap()`。

## M4 用户门户
1. `usePortalMe` 出错但不是 401（网络断开、500）时不得显示登录页，改显示“加载失败 + 重试”，已有数据则保留。
2. 概览“总额度/总已用/不限量”把已过期、已停用的套餐也算进去了 → 只算 active（后端 portal_overview.go），没有 active 时前端按主套餐展示。
3. 日均用量：`daily_30d` 只含有流量的日期，前端取“最后 7 个点”会取到很久以前的数据 → 后端补齐 30 天（无流量为 0），前端按最近 7 个自然日算。
   套餐计量方式/倍率与原始流量不同，预计用完日要按套餐本周期用量推算，不用原始流量。
4. `period_kind = days` 显示成英文 days → “按固定天数重置”。
5. 退出登录失败时提示并停在原页；后端删会话失败要返回 500。`GetUserTotalTraffic` 出错要记日志。
6. 登录锁定按用户名计数，任何人都能把别人的账号锁 15 分钟 → 改为“用户名+来源 IP”锁 15 分钟，另设全局用户名维度更高阈值（例如 15 分钟 50 次）防分布式爆破；TOTP 步骤同样处理。已登录会话不受影响。
   不得降低现有单 IP 的限制；补测试。
7. 关闭两步验证时 TOTP 码也要防重放（consumeStep）。

## M5 主控退出可能卡住
`server.Run` 退出时 `bgWg.Wait()` 无上限。改为最多 15s，超时记录 Error 后继续退出。

## 验证
- vet、`-race ./internal/core/... ./internal/agent/... ./internal/master/...`
- web build、lint、check-buttons、check-dirty-dialogs
- `regress.sh x1`（协议矩阵）、`regress.sh ui`，以及与门户、用户停用断流相关的 e2e
- 新增 e2e 或单测证明 H1（下载 > 超时不断）与 H2
