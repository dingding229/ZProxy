# FIX1：节点地址校验 + 反代真实 IP 配置引导

执行者：T2。开始前先读 `AGENTS.md`。

## 背景（线上实例检查发现）

1. 新建节点后地址字段被存成了一串 16 位随机字符（疑似浏览器/密码管理器自动填充了生成的密码），主控照单全收。订阅会用这个地址生成节点，客户端无法连接。
2. 面板部署在 Cloudflare → 宿主机反代 → 容器之后，`trusted_proxies` 为空，审计日志、登录会话里记录的 IP 全是 Docker 网关 `192.168.144.1`，登录限流、锁定也会因此按同一个 IP 计算。

## 任务

1. **节点地址**
   - 后端（`internal/master/server` 节点创建与更新）：地址必须是合法域名（RFC 1123 主机名，至少含一个点或为 `localhost`）、IPv4 或 IPv6，否则 400 `invalid_address`；中继地址 `relay_address` 非空时同样校验。补单元测试。
   - 前端 `CreateNodeDialog.tsx` 与编辑节点对话框：同样的 zod 校验与中文错误提示；地址输入框加 `autoComplete="off"`、`data-1p-ignore`、`data-lpignore="true"`、`spellCheck={false}`，防止密码管理器填充。
   - 节点详情页：已存地址不合法时显示醒目提示「节点地址无效，订阅将无法连接」，并引导编辑。

2. **可信反代引导（设置页）**
   - 「可信反代地址」下方增加两个快捷按钮：「添加 Docker 网段」（追加 `172.16.0.0/12`、`192.168.0.0/16`、`10.0.0.0/8`）与「添加 Cloudflare IP 段」（追加 Cloudflare 官方公布的全部 IPv4/IPv6 段，写死在前端常量里并注明来源与日期）；去重后填入，不自动保存。
   - 当前会话 IP（登录会话列表已有）是内网/回环地址且 `trusted_proxies` 为空时，在该字段上方显示提示：说明为何日志里都是内网 IP、经 Cloudflare 时两组都要添加。
   - 确认后端 `withRealIP` 在「Cloudflare → 宿主机反代 → 容器 Nginx → 主控」链路下，两组网段都信任时能取到真实客户端 IP；补一个对应的单元测试（XFF 链：`客户端, CF边缘, Docker网关`）。

## 约束

- 本任务只改：节点相关后端 handler 与测试、`CreateNodeDialog.tsx`、编辑节点对话框、节点详情页、设置页相关组件。
  `web/src/lib/protocols.ts`、`NodeInstallCard.tsx`、`internal/agent/**` 由 T3 同时在改，不要碰；不改 `package.json`、`go.mod`。
- 只用测试服务器构建/测试；不得 commit。
- 验证：`go vet ./...`、相关包 `go test -race`、`web.sh run lint`、`web.sh run build`、`scripts/dev/regress.sh ui m1` 全部通过。
- 交付报告按 `AGENTS.md` 格式。
