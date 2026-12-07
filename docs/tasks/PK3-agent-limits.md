# PK3：Agent 按「用户 × 入站」限速、并发上限、移除即断开、峰值采样

负责会话：T4　允许修改契约：否（契约已改好：`wire.UserCred.RateUpBps/RateDownBps/MaxConns`、`wire.TrafficItem.PeakUpBps/PeakDownBps`、`core.User` 同名字段）

先阅读 `docs/design/plans.md` §1.3、§3（网速峰值）、§5。

## 任务
1. Agent 把 UserCred 的限速字段传到 core.User；所有协议都要能拿到。
2. 限速：令牌桶，上下行独立，按 (用户, 入站) 共享（同一用户在该入站上的全部连接共用一个桶）。热更新限速值不中断连接。
   覆盖矩阵：socks5、ss2022（含 chacha20 每用户端口）、anytls、Xray 承载的 vless/trojan/vmess/shadowsocks、hysteria2、snell（独立进程：可用 nft 按端口限速或其他方式）、中转入口（F1b，按落地入站的用户计）。做不到的列出原因。
3. 并发上限：TCP 连接 + UDP 会话计数，超出拒绝新连接并计数（debug 日志）。
4. 用户从某入站移除（新配置中不再含该用户）时，断开该用户在该入站上的全部现有连接；整个入站删除时断开全部。逐协议确认并补齐。
5. 峰值：每个 (用户, 入站) 按 1 秒采样，TrafficReport 里填区间最大值 `PeakUpBps/PeakDownBps`。注意采样不能给热路径加锁竞争（用原子计数 + 每秒一个 goroutine 读取差值）。
6. 测试：令牌桶单测；限速精度（设 1 MB/s 跑 10 MB，耗时 9–11 秒）；并发上限；移除断开；峰值；全部 `-race`。
   新 e2e `scripts/dev/e2e-pk3.sh`（槽位）：至少覆盖 ss2022、vless-reality、anytls、hysteria2、snell 的限速与移除断开。手工改数据库或用测试钩子下发限速均可（PK1 的 API 可能尚未完成）。
7. 性能：不限速时吞吐回退不超过 3%（对比改动前，用已有吞吐测试）。

## 注意
- T6 刚重写了 `internal/core/proto/ss2022`（SS3，已验收），在其基础上改。
- 不要碰主控 store / configbuild（PK1 在改）。
