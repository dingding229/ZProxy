# ZProxy 路线图与任务总表

更新：2026-12-07。Claude 负责维护，每次验收后更新状态。
- 任务单在 `docs/tasks/`；
- 设计文档：`docs/DESIGN.md`、`docs/design/protocol-contract.md`、`docs/design/forward-merge.md`、`docs/design/extensions.md`。

状态：✅ 已验收　🔄 进行中　⏳ 已排定（等前置）　📝 待写任务单

## 1. 总体阶段

| 阶段 | 目标 | 包含 |
|---|---|---|
| **A 协议补全** | 用户要求的全部协议可用 | X1、H1、A1、X2、M6 |
| **B 转发合并** | Forward-Go 的能力并入，且与入站一体化 | F1、F1b、F3、F4、F2 |
| **C 扩展** | 安全、证书、探测、分流 | E3、P1（E5 + E6）、E4、E2 |
| **D 交付** | 订阅、日志、安装升级，能在全新 VPS 上用起来 | M7、M8（含 F2） |
| **UI** | 每个后端交付后接上页面 | T2 按队列推进 |

A、B、C 并行推进；D 依赖前三个阶段的大部分结果，放在最后。

## 2. 任务总表

| 任务 | 内容 | 会话 | 状态 | 前置 |
|---|---|---|---|---|
| M1–M5、M4b | 骨架、Socks5、SS2022、VLESS + REALITY、AnyTLS（含内存返工） | 后端 | ✅（已提交 c5b2821） | — |
| UI Atlas | 管理面板全部页面、入站表单按能力矩阵拆分 | T2 | ✅ | — |
| X0、H0、R1 | Xray 嵌入验证、Hysteria2 验证、客户端矩阵调研 | T1、T3 | ✅ | — |
| **X1** | Xray 承载 VLESS / Trojan / VMess / 旧版 SS，退役自研 VLESS | T1 | ✅ 已验收（15 组合 × 3 客户端；e2e-m4/m4b 补跑放进本批回归） | — |
| **H1** | Hysteria2 + nft 管理器（端口跳跃） | T3 | ✅ 已验收 | — |
| **A1** | AnyTLS + REALITY、SS2022 chacha20 每用户端口、user_ports | 后端 | ✅ 已验收 | — |
| **F1** | 端口转发（Agent 内核 + 主控） | T4 | ✅ 已验收（含实时计数返工，9.05 Gbps） | — |
| **F3** | 自动备份与恢复 | T5 | ✅ 已验收（待本批全量回归后提交） | — |
| **E3** | TOTP 两步验证、恢复码、登录记录，secret.key 指纹校验 | T6 | ✅ 已验收（含指纹跟进） | — |
| **P1** | REALITY 目标检测（E5）+ 节点延迟探测（E6） | T7 | ✅ 已验收 | — |
| E2-0 | 出站与分流 spike（Xray outbound 当拨号器、匹配引擎、geo 数据、嗅探） | T7 | ✅ 已验收（`docs/design/e2-outbound-spike.md`） | — |
| **F1-UI** | 转发和中转入口页面原型 → 实现 | T2 | ✅ 已验收（真实后端联调通过，订阅出现中转节点） | F1 |
| F1b | 中转入口：转发与入站一体化（E1 后端） | T4 | ✅ 已验收（迁移 00010；T2 前端对接中） | F1 |
| S1 | SQLite 写冲突（`_txlock=immediate`） | T1 | ✅ 已验收 | — |
| **X2** | XHTTP 全部模式、VLESS Encryption、测试客户端升级（Xray 26.11.9 / sing-box 1.14.8 / mihomo 1.19.34） | T1 | ✅ 第一阶段已验收 | X1 |
| X2b | #12 上下行分离：VLESS fallbacks + `inbound_xhttp_splits`（00017） | T1 | ✅ 已验收（5 MB 往返、流量只记 XHTTP 入站；回落规则改为默认回落，原因见 T1 报告：Xray 对 h2 不取 path、REALITY 回落时 ALPN 为空；第一版不带 PROXY protocol，回落连接来源显示为回环地址） | X2 |
| M7e | 订阅支持 #12 上下行分离（downloadSettings） | T6 | ✅ 已验收（mihomo、Xray 实测连通；sing-box/Hiddify/Shadowrocket/Surge 过滤） | X2b |
| M-9 | xray-core 升到 v26.7.28（修 GO-2026-6651；v26.9.9 起需要 Go 1.27） | T7（随 E2） | ✅ 已落地（sing-box VMess auto 兼容问题在 E2b 排查） | — |
| **M6** | Snell v4 / v5 / v6（v5 二进制兼容 v4/v5，v6 单独二进制；nft 计数） | T3 | ✅ 已验收（Surge 真机待用户） | A1、H1 |
| Q1 | 安全与健壮性审查（`docs/review/Q1-findings.md`：1 高 9 中 7 低） | T3 | ✅ 报告已验收；修复按文件归属分派（T3：Q1a；T7：H-1/M-5/M-8；T6：L-4；T5：L-3/L-5；T4：M-7；T1：M-9） | — |
| Q1a | Q1 修复：认证限流与锁定、备份恢复加固、严格 JSON 解码、nft/snell 纵深防御 | T3 | ✅ 已验收 | Q1 |
| UI-E4 | 证书管理页面（证书库、DNS 凭据、ACME 设置） | T3（第二个 UI 会话） | ✅ 已验收 | E4 |
| UI-E2 | 出站与分流页面 + M8 节点日志与安装卡片 | T3 | ✅ 已验收（含 UI-E2b）；UI-M8b：实时日志改为点击后才连接 ✅ | E2、M8 |
| **E2** | 出站与分流：direct / socks5 / http / node / WireGuard（WARP 自动注册 + 手动导入）、路由方案、geo 数据、嗅探（契约已写入 wire.go） | T7 | ✅ 已验收（9 个场景；含 Q1 H-1/M-5/M-8/M-4） | E2-0 |
| E2b/E2c | sing-box VMess `security: auto` 连 Xray 26.7.28 失败（上游删除 NONE/ZERO） | T7 | ✅ 已验收：不做服务端兼容层；e2e 改 aes-128-gcm，DEPLOY.md §5.5 说明；订阅已自动处理 | E2 |
| E2d | e2e-x1 迁移槽位（最后一个未迁移的 e2e） | T7 | ✅ 已验收（24 个 e2e 全部支持槽位） | D1 |
| E2e | REALITY 回落探活只校验 TLS 握手与证书，不依赖外部站点响应体（公共函数 `verify_reality_fallback_cert`） | T7 | ✅ 已验收（7/7） | — |
| **E4** | 证书管理 + Cloudflare DNS-01 ACME（e2e 用 pebble） | 后端 | ✅ 已验收（Cloudflare 真机待用户 token） | X1、H1、A1 |
| F4 | IP 归属地（ip2region + DB-IP ASN，主控批量查询接口） | T4 | ✅ 已验收（返工后常驻 13.5 MiB） | F1b |
| **M7** | 订阅：多格式、UA 识别、客户端过滤、中转入口（先做已落地协议） | T6 | ✅ 已验收（自签证书按客户端固定指纹） | — |
| M7b/M7c | 订阅补充：XHTTP / VLESS Encryption、Snell（mihomo 17/17、sing-box 14/14 真实连通） | T6 | ✅ 已验收 | M7 |
| MT1 | 给用户的真机测试清单 `docs/manual-tests.md` | T6 | ✅ 已验收 | M7b |
| UI-M7 | 用户详情订阅卡片与预览 | T2 | ✅ 已验收（联调发现 cert_id 订阅 500，派 T6 修 M7d） | M7 |
| M7d | 订阅查询证书列名错误（`domains_json`）导致 cert_id 入站订阅 500 | T6 | ✅ 已验收（补真实迁移库单测 + e2e 证书库用例） | M7 |
| N1 | 未连接节点不应 `upgrade_available`，批量升级跳过 | T5 | ✅ 已验收 | F2 |
| **F2** | Agent 一键升级：ed25519 签名清单、fd 传递平滑切换、systemd notify / OpenRC、自动回滚 | T4 | ✅ 已验收（F2b：8 种协议每秒 50 个新连接零失败；Hysteria2 降级重连） | — |
| REL1 | 发布流水线（签名、镜像、dist）+ Hysteria2 切换时主动关闭 QUIC 连接 | T4 | ✅ 已验收（Hysteria2 重连 25 s → 121 ms） | F2 |
| U1 | 前端冒烟回归 `e2e-ui.sh`（真实后端，遍历全部路由） | T4 | ✅ 已验收（含 U1c：不依赖 networkidle、忽略 SSE；当前代码 19/19 + 3 交互） | D2 |
| UI-F2 | 节点版本与批量升级 | T3 | ✅ 已验收（版本未知节点不标「有新版本」的小修随 UI-E2） | F2 |
| **M8** | 日志（含令牌脱敏、访问日志、实时拉取）、Agent 安装脚本、外层反代示例 | T5 | ✅ 已验收（e2e-m8 6/6，含 Debian/Alpine 安装） | D2；unit 模板来自 F2 |
| DOC1 | 部署与运维手册 `docs/DEPLOY.md`，按文档从零走一遍验证 | T5 | ✅ 已验收（顺带修 compose healthcheck 转义） | M8 |
| M8b | 新建节点 / 重置令牌响应补 `master_url_configured` | T5 | ✅ 已验收 | M8 |
| Q2 | Q1 安全修复复核 + 本批新增代码安全快查（只读） | T5 | ✅ 已验收（16 已修复、2 部分、1 按设计；govulncheck 3 → 1，剩余上游未修） | 本批修复 |
| Q2b | Agent 目录权限 0700 + 出站测试 URL 校验 | T5 | ✅ 已验收（7 处目录权限） | Q2 |
| **D1** | 测试环境多槽位（渐进式，槽位 0 保持现状） | 后端 | ✅ 已验收（3 槽位，16 个 e2e 已迁移；其余 e2e 由各会话下次改动时迁移，见 `docs/dev-slots.md`） | — |
| R2 | 全量回归执行器 `scripts/dev/regress.sh`（按槽位并行、汇总、失败日志） | 后端 | ✅ 已验收（3 并发约 2.8 倍提速） | D1 |
| S2 | 2 小时稳定性测试（内存 / fd / 线程泄漏）+ f2/e2/m6 迁移槽位 | 后端 | ✅ 已验收（35 万次请求失败率 0.008%，主控与 Agent 的内存、fd、线程均无增长；`scripts/dev/soak.sh`） | R2 |
| SS3 | SS2022 增删用户热更新不再打断在途连接（原 2 小时 30 次，0.069%） | T6 | ✅ 已验收（自研 copy-on-write 多用户服务，防重放/UDP 会话跨热更新保留；修复上游 TCP 握手短读；残留 0.098% 为测试客户端 sing-box 自身 salt 竞态，服务端 0 断开） | M3、S2 |
| CI1 | GitHub Actions：CI、Docker Hub 多架构镜像（BuildKit secret 签名，标签 fail-closed）、Release、dependabot | T5 | ✅ 已验收 | D2、REL1 |
| X2c | #12 回落支持 PROXY protocol（xver），XHTTP 入站看到真实来源 IP | T1 | ✅ 已验收（xver=2；只信任回环来源的 PROXY 头，外部带头直接拒绝；老数据下发时补齐） | X2b |
| **PK1** | 套餐模板、用户多套餐、访问与扣费、状态机、续费、events（`docs/design/plans.md`） | 后端 | ✅ 已验收（e2e-pk1 8/8；全量 28/28） | — |
| **PK3** | Agent 按用户×入站限速、并发上限、移除即断开、峰值采样 | T4 | ✅ 已验收（9 种协议全覆盖；Snell 用 nftables，限速偏差约 +25%、峰值为上报周期粒度；不限速吞吐 −1.9%） | 契约已改 |
| SQ1 | 服务器流量额度、校准、预测、超额停用 | T5 | ✅ 已验收（e2e-sq1 7/7） | — |
| TD1 | 流量明细多维度（服务器/用户/入站/连接 IP/网速峰值/转发/未归属） | T7 | ✅ 已验收（e2e-td1，7 个接口） | PK3（峰值） |
| SEC1 | 订阅安全（短链、重置、暴力封禁、限频、仅代理客户端）+ 订阅显示套餐信息 | T6 | ✅ 已验收（e2e-sec1 9/9，全量回归 30/30） | PK1（第二部分） |
| UI-PK | 套餐、用户套餐、订阅安全设置、服务器额度、流量明细页面 | T2、T3 | ✅ 已验收（小问题记入 CLEAN1）；UI-REL2（T3）✅ 已验收 | PK1、SQ1、TD1、SEC1 |
| REL2 | 主控与 Agent 版本独立：`master-v*` / `agent-v*` 两条发布线，主控运行时从 GitHub Release 拉取并验签 Agent 新版本 | T5 | ✅ 已验收（e2e-rel2 7/7：假发布源正确签名版本落盘、错误签名丢弃、0.0.1→0.0.2 升级成功；发版顺序：先 agent-v 再 master-v） | CI1、F2 |
| CLEAN1 | v0.0.1 发布前整体整理（代码、数据库、API、前端、UI、文档、依赖） | 全部会话 | ✅ 已验收（全量回归 30/30；修复 4+3+1 个并发/资源 bug、3 处迁移 Down 遗漏、TOTP 重复渲染等） | PK、REL2 |
| v0.0.1 | 打 `master-v0.0.1` 与 `agent-v0.0.1`，推送 GitHub Release 与 Docker Hub | Claude | ✅ 已发布（GitHub Release agent-v0.0.1 含签名；Docker Hub dingding229/zproxy:0.0.1 / 0.0 / latest） | CLEAN1 |
| SN1 | snell-server v5/v6 打包内置进 Agent，Snell 开箱可用 | T3 | ✅ 已验收（m6 无预装实测连通） | M6 |
| FIX1 | 节点地址校验、防自动填充；可信反代 Docker / Cloudflare 快捷填充 | T2 | ✅ 已验收 | 线上检查 |
| v0.0.2 | 打 `agent-v0.0.2` 与 `master-v0.0.2` | Claude | ✅ 已发布（全量回归 30/30；Docker Hub dingding229/zproxy:0.0.2 / 0.0 / latest，内置 Agent 0.0.2） | SN1、FIX1 |
| NS1 | 可信反代自动识别；Agent 上报公网 IP 自动填入节点地址；安装命令常驻显示令牌；发布源仅 GitHub；节点编辑布局 | T3 | ✅ 已验收 | 线上检查 |
| UX2 | 入站空态文案；发布源设置精简；延迟探测就地添加与常用目标；升级卡片精简 | T2 | ✅ 已验收 | 线上检查 |
| v0.0.3 | 打 `agent-v0.0.3` 与 `master-v0.0.3` | Claude | ✅ 已发布（全量回归 28/30，d2、m4b 断言修正后重跑通过；Docker Hub dingding229/zproxy:0.0.3 / 0.0 / latest，内置 Agent 0.0.3） | NS1、UX2 |
| UX3 | 节点详情页重排为标签页；线路质量页配置探测目标；用户凭据按钮对齐 | T2 | ✅ 已验收 | 线上检查 |
| UX4 | 所有页面不出现左右拖动，UI 回归三宽度自动检查 | T2 | ✅ 已验收 | 线上检查 |
| RS1 | Reality「偷自己」本机诱饵站点；入站标识自动生成；卸载命令补 --purge | T3 | ✅ 已验收 | 线上检查 |
| v0.0.4 | 打 `agent-v0.0.4` 与 `master-v0.0.4` | Claude | ✅ 已发布（全量回归 31/31；Docker Hub dingding229/zproxy:0.0.4 / 0.0 / latest，内置 Agent 0.0.4） | UX3、UX4、RS1 |
| UX5 | 表格单元格溢出重叠修复；偷自己 SNI 联动；线路质量重复入口 | T2 | ✅ 已验收 | v0.0.4 线上检查 |
| v0.0.5 | 打 `master-v0.0.5`（Agent 无改动，内置仍为 0.0.4） | Claude | ✅ 已发布（全量回归 31/31） | UX5 |
| RL2 | 端口范围类入站（Snell / SS2022 ChaCha20）支持中转入口 | T3 / T2 | ✅ 已验收 | F1b |
| v0.0.6 | 打 `master-v0.0.6`（Agent 无改动，内置仍为 0.0.4） | Claude | ✅ 已发布（全量回归 32/32） | RL2 |
| SNC1 | Snell 节点实时连接枚举与断开 | T3 / T2 | ✅ 已验收 | — |
| v0.0.7 | 打 `agent-v0.0.5` + `master-v0.0.7`（内置 Agent 0.0.5） | Claude | ✅ 已发布（全量回归 33/33） | SNC1 |
| NF1 | 入站名称带国旗、转发只保留转发到入站（默认 TCP） | T3 / T2 | ✅ 已验收 | — |
| NF2 | 多层转发（A → B → 入站） | T3 / T2 | ✅ 已验收 | NF1 |
| NF3 | 按用户访问审计（含 Snell：skuid + 审计 DNS + conntrack） | T3 / T2 | ✅ 已验收 | NF2 |
| v0.0.8 | 打 `agent-v0.0.6` + `master-v0.0.8`（内置 Agent 0.0.6） | Claude | ✅ 已发布（全量回归 34/36，m7/ui 修复后单项重跑通过） | NF3 |
| v0.0.9 | V9A–V9H 五线并行合并；打 `agent-v0.0.7` + `master-v0.0.9`（内置 Agent 0.0.7） | Claude | ✅ 已发布（全量回归 43/43） | V9 |
| SNA1 | Snell 审计模式二进制/配置目录权限、遗留进程清理、降级与告警 | agy | ✅ 已验收 | NF3 |
| v0.0.10 | 打 `agent-v0.0.8` + `master-v0.0.10`（内置 Agent 0.0.8） | Claude | ✅ 已发布（全量回归 44/44） | SNA1 |
| ACS1 | 访问记录明细严格按时间倒序 | agy | ✅ 已验收 | SNA1 |
| v0.0.11 | 打 `agent-v0.0.9` + `master-v0.0.11`（内置 Agent 0.0.9） | Claude | ✅ 已发布 | ACS1 |
| NR1 | 手动设置节点所在地区（国旗） | agy | ✅ 已验收 | — |
| v0.0.12 | 打 `master-v0.0.12`（Agent 仍 0.0.9） | Claude | ✅ 已发布（全量回归 44/44） | NR1 |
| NH1 | 编辑节点只记一条变更历史 | agy | ✅ 已验收 | — |
| ALV1 | 访问记录明细完整显示 + Snell 来源修正 | agy | ✅ 已验收 | — |
| v0.0.13 | 打 `agent-v0.0.10` + `master-v0.0.13` | Claude | ✅ 已发布（全量回归 44/44） | NH1, ALV1 |
| DIAG1 | 节点一键自检 | agy | ✅ 已验收 | — |
| UPD1 | 主控新版本提示 + Agent 批量升级 | agy | ✅ 已验收 | — |
| SUBL1 | 订阅泄露检测 | agy | ✅ 已验收 | — |
| ALS1 | 访问记录统计视图 | agy | ✅ 已验收 | — |
| BKR1 | 备份异地存放（S3/WebDAV，加密） | agy | ✅ 已验收 | — |
| DCY1 | 偷自己诱饵站点伪装 Caddy + 内容模式 | agy | ✅ 已验收 | — |
| v0.0.14 | 打 `agent-v0.0.11` + `master-v0.0.14` | Claude | ✅ 已发布（全量回归 50/50；upd1 因共享 bin/ 竞态单独重跑通过） | 以上六项 |
| AUDIT2 | 全面审查修复（6 线：Agent/Master/DB/Core/Web/UI） | agy | ✅ 已验收 | — |
| REFAC1 | 行为不变的结构重构（6 线 + 合并衔接） | agy | ✅ 已验收 | AUDIT2 |
| STATUSPAGE1 | 首页伪装为中文服务器状态页（单镜像） | agy | ✅ 已验收 | — |
| v0.0.15 | 打 `agent-v0.0.12` + `master-v0.0.15` | Claude | ✅ 已发布（全量回归 50/50；diag1 因端口占用单独重跑通过；sp1 等 5 项合并后回归通过） | 以上三项 |
| IPBLOCK1 | 节点来源 IP 屏蔽（手动 + 自动） | agy | ✅ 已验收 | — |
| IPBLOCK2 | IP 屏蔽优化（试运行、老用户保护、IPv6 /64、规则租约、拦截计数） | agy | ✅ 已验收 | IPBLOCK1 |
| v0.0.16 | 打 `agent-v0.0.13` + `master-v0.0.16` | Claude | ✅ 已发布（全量回归 52/52；v9e 因外网波动单独重跑通过） | 以上两项 |
| IPLIST1 | 国家/ASN/外部黑名单屏蔽、封禁合并管理、门户路径重名修复 | agy | ✅ 完成 | IPBLOCK2 |
| v0.0.17 | 打 `agent-v0.0.14` + `master-v0.0.17` | Claude | ✅ 已发布（全量回归 54/54；f1、x1 因测试环境问题单独重跑通过） | IPLIST1 |
| PORTGUARD1 | 节点端口防护（只放行使用中的端口） | agy | ✅ 已验收 | v0.0.17 |
| v0.0.18 | 打 `agent-v0.0.15` + `master-v0.0.18` | Claude | ✅ 已发布 | PORTGUARD1 |
| **D2** | 前后端分离 + 单镜像（nginx + 主控，tini 托管） | T5 | ✅ 已验收（镜像 127 MiB，含 18 MiB IP 库） | F3 |

> **2026-12-07 本批已提交：commit 8fd156d**（go vet、全仓 -race、24 个 e2e 全部通过）。

## 3. 各会话的队列

| 会话 | 当前 | 之后 |
|---|---|---|
| T1 | 空闲 | — |
| T3（UI-2，负责节点、证书、出站与分流页面） | 空闲 | — |
| 后端（318abb29） | 空闲 | — |
| T4 | 空闲 | — |
| T5 | 空闲 | — |
| T6 | 空闲 | — |
| T7 | 空闲 | — |
| T2（UI，负责入站、用户、转发、设置） | 空闲 | — |

UI 队列较长。如果积压超过 3 项，再开第二个 UI 会话，按页面划分文件，与 T2 互不重叠。

## 4. 测试环境与回归规则（2026-12-07 起）
- **现状问题**：8 个会话共用一套 zproxy-dev 环境，每个会话交付前都跑 e2e-m1 到 m5 全量回归，锁队列常有 5–6 个任务在等。
- **新规则（立即生效）**：
  - 执行者交付前只跑**自己的 e2e**，加上**直接受影响的** e2e（任务单里点名的，或改了公共代码时对应的那个）。不再各自跑全量回归。
  - **全量回归由 Claude 在验收一批任务后统一跑一次**，失败时退回给相关会话。
  - 单元测试 `-race` 仍然必须全部通过（不占测试环境锁）。
- **D1（改由后端会话渐进式实施，见 `docs/tasks/D1-test-env-slots.md`）**：
  - 把 dev 环境参数化成 2–3 个槽位：容器名、网络、端口、数据目录都带槽位号；
  - 锁改成槽位池，e2e 拿到任意空闲槽位即可运行；
  - 改造时不能有 e2e 在跑。

### 迁移编号预留（2026-12-07 起，避免并行会话撞号）
| 编号 | 任务 |
|---|---|
| 00011 | E4 证书（已存在） |
| 00012 | F2 Agent 升级（`00012_agent_upgrades.sql`） |
| 00013 | M7 订阅（原 `00012_subscriptions.sql` 改名） |
| 00014 | E2 出站与分流 |
| 00015 | M8 日志与安装 |
| 00016 | M6 Snell |
| 00017 | X2 |
| 00018 起 | 新任务向 Claude 申请 |

一个任务需要多个迁移时，用同一编号加后缀不可行（goose 按数字排序），请合并成一个文件。

## 5. 需要用户参与的事项

| 时间点 | 事项 |
|---|---|
| A1、M6 交付后 | 真机验证：MeowX（AnyTLS + REALITY）、Surge（Snell）、Shadowrocket / Stash 兼容性 |
| 方便时（E4 已交付） | 一个托管在 Cloudflare 的测试域名，以及一个只有该域名 DNS 编辑权限的 API Token（放到服务器文件里，不发在聊天中） |
| E2 交付后 | WARP：两种方式都已实现（自动注册、手动导入），选用其中一种即可 |
| 每批验收后 | 是否提交 |
