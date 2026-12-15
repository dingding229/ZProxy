# EXTPARSE：外部来源支持混合与 Surge 风格节点行

工作目录：/Volumes/SSD/项目/ZProxy/.wt/w62（分支 extparse，基于 integ1011）。只在这里改，不要 commit。遵守 AGENTS.md：本地禁止编译、构建、测试，全部走 scripts/dev/*.sh；先跑 scripts/dev/web.sh install。

## 现象
用户反馈这类行无法解析（值为示例）：
`🇲🇴 Demo GZ -> Demo MO | Snell = snell, 203.0.113.9, 50004, psk = 0123456789abcdef0123456789abcdef, version = 5`
已实测（internal/master/extsub/parse.go）：只有这一行时能解析，但 UDP 变成 false；以下情况失败：
- 第一行是 `A = anytls, ...`（looksLikeSurgeProxy 只看首个有效行且类型清单缺 anytls）→ 整段「无法识别」；
- 前面有 `// 注释` 行 → 整段「无法识别」；
- 与 URI 混贴（trojan://… 加 Snell 行）→ 只解析 URI，Snell 行静默丢弃，状态还是 ok；
- 中文逗号「，」、缺名称（`= snell, …` 或 `snell, …`）→「无法识别」。
先用完整接口链路（预览、保存、刷新、用户最终订阅）复现并排查单行是否还有别处会失败（例如正则过滤、SSRF、门户表单、渲染阶段），在报告里写明结论。

## 要求
1. 文本类内容改为逐行识别：同一份内容里允许 Surge/Loon 行、URI 行、注释（# ; //）、空行任意混合；遇到任一无法识别的行不影响其他行。Clash YAML、sing-box JSON、Base64、HTML 检测保持原判定顺序。Base64 解码后的内容若是 Surge 风格行也要支持。[Proxy] 段存在时只取该段的规则保持不变。
2. 类型清单补齐 Surge/Loon 的别名与当前系统已支持的协议（anytls、hysteria2/hy2、ss、vmess、vless(Loon)、trojan、snell、socks5/socks5-tls、http、https 等），识别与解析共用同一份清单。无法支持的类型（tuic、wireguard、ssh 等）计入「跳过」并写中文原因，不能让整段失败。
3. 容错：等号两侧空格、全角逗号与全角等号、引号包住的名称和值、行尾逗号、NBSP 与零宽字符、CRLF、名称里含 `=`（从类型处反向匹配而不是取第一个等号）、名称含 `->`、`|`、emoji。没有名称时用「协议 地址:端口」。密码值内容不得被全角转换改动。
4. Snell：补全 mode、reuse、obfs、obfs-host、shadow-tls-password/sni/version 的读取并带到输出（Node 已有 ShadowTLS、SnellMode 字段）；UDP 未写明时默认 true，显式 udp-relay=false 才为 false；版本缺省保持 4，不支持的版本（1–3）跳过并说明，不能悄悄当成 4。其他协议未写 UDP 时的默认值按 Surge 语义核实，除 Snell 外保持现状。
   核对同一条 Snell 在 Clash / sing-box / Surge 输出里的字段完整。UDP 默认值变化会影响 NodeFingerprint（用户自定义排序的键）：确认已有排序不会丢失，必要时兼容旧指纹。
5. 错误信息：预览和保存结果给出「识别 N 个，跳过 M 行」，列出行号与中文原因（不得回显密码或整行内容）。全部失败时给出第一条具体原因，而不是笼统的「无法识别」。
6. 门户「节点内容」占位文字和说明加上 Surge 格式示例（用文档保留地址）。
7. 测试：以上每种写法都有单测，含混合内容、注释在首行、Base64 内 Surge 行、`[Proxy]` 完整配置、模糊测试不 panic、2 MiB 输入性能；端到端单测从创建来源到最终 Clash/Surge 订阅输出含该节点。相关包 -race、vet、build、前端 lint/build/node --test。smoke.mjs 加一条门户粘贴混合内容并预览的交互；构建镜像后跑 `UI_SMOKE_IMAGE=zproxy:w62 scripts/dev/regress.sh ui subl1 m7`，若 scripts/dev 有外部来源专用 e2e 也一起跑。
8. 更新 CHANGELOG 的 [Unreleased]，不写版本号。代码、测试、截图、报告不得出现真实 IP、域名、节点名或密码。

完成后按 AGENTS.md 格式交付报告。
