# SEC1：订阅安全 + 订阅显示套餐信息

负责会话：T6　迁移编号：**00023**　允许修改契约：否

规格见 `docs/design/plans.md` §4 与 §1.6。

## 第一部分：订阅安全（现在开始）
1. 短链接 `/s/<code>`、用户级「重置订阅链接」（长令牌 + 短码一起换）、可关闭长链接。
2. 无效令牌 / 短码暴力防护（封禁）、按 IP 频率限制（429）、不封禁内网 IP 开关、仅限代理客户端开关（UA 识别复用 M7）。
3. 封禁持久化表 + 内存计数；`GET/DELETE/POST /api/sub-security/bans`；阈值在 settings，`GET/PUT /api/settings/sub-security`，即时生效。
4. 写 events（表由 PK1 创建；若尚未合入，与 SQ1 同样处理：迁移里 `CREATE TABLE IF NOT EXISTS events`）。
5. 真实 IP 一律走已有信任代理头逻辑；被封禁时的 404 与令牌不存在的 404 响应完全一致（时间上也不要有明显差异）。
6. 单测 + e2e `scripts/dev/e2e-sec1.sh`（槽位）：短链可用、重置后旧链失效、暴力封禁与解封、429、浏览器 UA 403。
7. API 文档 `docs/design/sec-api.md`。

## 第二部分：订阅显示套餐信息（等 PK1 交付后，Claude 会通知你）
subscription-userinfo 头、只输出可用入站、可选剩余流量/到期信息节点（plans.md §1.6）。
