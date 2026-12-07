# ZProxy 真机订阅测试清单（MT1）

> 本文档面向人工真机验证，覆盖自动化测试（Linux 容器内 `mihomo v1.19.34` 与 `sing-box v1.14.6`）无法运行的闭源 / 桌面 / 移动端客户端。
>
> **使用方法**：在对应客户端逐项测试，勾选 `[x]` 并在「实测结果」列填写 `PASS` / `FAIL` / `SKIP`，有异常时按第 0.3 节记录故障信息，填完后整份发回给 Claude 汇总。
>
> **能力矩阵依据**：所有「应出现 / 应过滤」预期均严格对应当前后端实现（`internal/master/subscription/capability.go` 与 `docs/design/client-matrix.md` §1）；未在官方文档确认的组合标注「待真机确认」或按设计过滤。

---

## 0. 测试前准备

### 0.1 获取订阅链接（面板位置）

1. 登录 ZProxy 管理面板，进入 **「用户」→ 点击目标用户进入详情页（`UserDetailPage`）→「订阅」区域**。
2. 订阅基础地址格式为：
   ```text
   https://<你的面板域名>/sub/<sub_token>
   ```
   - **自动识别（推荐先测一次）**：直接把不带参数的 `/sub/<sub_token>` 填入客户端，主控会按客户端 `User-Agent` 自动识别目标格式（优先级：`?target=` > `?flag=` > `User-Agent` > 兜底 `uri`）。
   - **显式指定格式**：在面板的订阅目标下拉框选择对应客户端，或在链接末尾追加 `?target=<目标名>`（如 `?target=surge`）。
   - 面板的 **「订阅预览」** 可提前查看每个目标客户端下哪些节点被包含、哪些节点被过滤及过滤原因，便于核对。

### 0.2 通用验证项说明

每个节点建议按以下 4 项检查：
1. **能连（TCP / HTTP）**：切换到该节点后访问 `https://www.gstatic.com/generate_204` 或外网网页能正常打开。
2. **测速 / 延迟**：客户端内置延迟测试返回有效延迟（> 0 ms），不超时。
3. **UDP（DNS / QUIC）**：能正常解析域名（如 `dig @1.1.1.1 example.com` 或客户端 UDP 连通测试；Snell / Socks5 / SS / SS2022 / VLESS / Trojan / VMess / Hysteria2 启用 UDP 时均应可用）。
4. **自签证书固定生效**：对使用**自签证书**的 TLS / Hysteria2 / AnyTLS 节点，在客户端节点详情里检查：
   - 支持证书固定的客户端（Surge / MeowX / Stash / v2rayN / Hiddify）应看到证书指纹字段（如 `server-cert-fingerprint-sha256`、`fingerprint`、`pcs`、`pinSHA256`、`certificate_public_key_sha256`），**不应出现** `skip-cert-verify=true` / `allowInsecure=1` / `insecure=true`；
   - 例外说明：Shadowrocket 的 VLESS/Trojan TLS（不支持 `pcs=`）及 AnyTLS 通用 URI（协议规范无固定参数）按设计回退为 `allowInsecure=1` / `insecure=1`，属正常行为。

### 0.3 出问题时请记录的信息

任意条目为 `FAIL` 时，请在文档末尾「故障记录表」或该行备注中提供：
- **客户端名称与完整版本号**（例如 `Surge iOS 6.x (Build xxxx)`、`MeowX 2.x`）
- **操作系统与版本**（例如 `iOS 18.x` / `macOS 15.x` / `Windows 11`）
- **节点名称**（面板生成的完整名称，如 `HK · Snell v6`）
- **使用的订阅链接形式**（自动 UA 还是显式 `?target=...`）
- **客户端报错原文或截图**（尽量保留完整错误码 / 日志片段）

---

## 1. Surge（iOS 6.x / macOS 6.12+）

- **订阅链接**：
  - 自动识别：`/sub/<sub_token>`（UA 含 `Surge` / `Surge%20iOS` / `SurgeMac` 自动命中 `surge`）
  - 显式指定：`/sub/<sub_token>?target=surge`（返回 `.conf` 文本，含 `[Proxy]` 与 `[Proxy Group]`）
- **导入步骤**：
  - iOS / macOS：作为「外部策略组 / Proxy List」或直接「从 URL 下载配置」导入；更新后查看 `[Proxy]` 列表。
- **按设计会被过滤、不应出现的节点**：
  - `SS2022 chacha20-poly1305`（Surge 6 官方文档未明确列出，保守过滤）
  - `Trojan TCP + REALITY`（支持未确认，过滤）
  - `Trojan gRPC + REALITY` / `Trojan gRPC + TLS`（Surge 6 不支持 Trojan gRPC）
  - `AnyTLS + REALITY`（Surge 6 不支持）
  - `Snell v4 / v5` 且 `obfs=tls`（Surge 6 对 Snell v4/v5 仅支持 `obfs=http`，`tls` 混淆过滤）
  - `VLESS XHTTP 分离`（#12 上下行分离，Surge 6 支持未确认，过滤）

| 勾选 | 测试项 / 节点类型 | 预期行为（含参数检查） | 实测结果 | 备注 / 版本 / 报错 |
|---|---|---|---|---|
| [ ] | UA 自动识别与导入 | 不带 `?target=` 导入成功，生成 `Proxy` / `Auto` 策略组 | | |
| [ ] | 过滤项核对 | 上述 6 类应过滤节点**均未出现**在节点列表中 | | |
| [ ] | **Snell v4**（`obfs=http` 或 `off`） | 语法含 `version=4`（有混淆时 `obfs=http`）、`reuse=true`；TCP + 测速 + UDP 正常 | | |
| [ ] | **Snell v5**（`obfs=off` 或 `http`） | 语法含 `version=5, reuse=true`；TCP + 测速 + UDP 正常 | | |
| [ ] | **Snell v6**（`mode=default` / `unshaped`） | 语法含 `version=6, mode=default`（或 `unshaped`）、`reuse=true`；无 `obfs` 参数；TCP + 测速 + UDP 正常 | | |
| [ ] | **VLESS TCP + TLS / Vision** | 能连、测速、UDP 正常；自签证书显示 `server-cert-fingerprint-sha256=` 且无 `skip-cert-verify=true` | | |
| [ ] | **VLESS TCP + REALITY / Vision** | 含 `reality-public-key=`、`reality-short-id=`；能连、测速、UDP 正常 | | |
| [ ] | **VLESS WS + TLS / gRPC + REALITY** | WS / gRPC 传输能连、测速正常 | | |
| [ ] | **VLESS XHTTP**（`packet-up` / `stream-up` / `stream-one` / `auto`） | 含 `xhttp=true, xhttp-path=..., xhttp-mode=...`（有 host 时含 `xhttp-host=`）；各模式能连、测速正常 | | |
| [ ] | **VLESS Encryption**（TCP + ENC / XHTTP + ENC） | 含 `encryption=mlkem768x25519plus...`，无 `tls=true`；能连、测速、UDP 正常 | | |
| [ ] | **Trojan TCP + TLS** | 能连、测速、UDP 正常；自签证书用 `server-cert-fingerprint-sha256=`，无 `skip-cert-verify=true` | | |
| [ ] | **Hysteria2**（含 Salamander / 端口跳跃） | 含 `salamander-password=`、`port-hopping=`；自签证书用 `server-cert-fingerprint-sha256=`，无 `skip-cert-verify=true`；能连、测速、UDP 正常 | | |
| [ ] | **AnyTLS + TLS** | 自签证书用 `server-cert-fingerprint-sha256=`，无 `skip-cert-verify=true`；能连、测速正常 | | |
| [ ] | **SS AEAD / SS2022 AES / VMess / Socks5** | 常规节点能连、测速、UDP 正常 | | |
| [ ] | **中转入口节点**（`Relay → Landing`） | 经中转节点能连；Hysteria2 中转节点**不含** `port-hopping=` | | |

---

## 2. MeowX（iOS / macOS `MeowX` 或 Android / Windows `meowC`）

- **订阅链接**：
  - 自动识别：`/sub/<sub_token>`（UA 含 `MeowX` / `meowC` 优先于通用 `Clash` 命中 `meowx`）
  - 显式指定：`/sub/<sub_token>?target=meowx`（Clash Meta YAML，含 `anytls` + `reality-opts` 扩展）
- **导入步骤**：在 MeowX / meowC 中「添加订阅 / 配置」粘贴 URL 并更新，检查节点列表与策略组。
- **按设计会被过滤、不应出现的节点**：
  - **无**（当前已落地的全部协议组合均对 MeowX 开放，包括唯一开放的 `AnyTLS + REALITY` 与 Snell v4/v5/v6）。

| 勾选 | 测试项 / 节点类型 | 预期行为（含参数检查） | 实测结果 | 备注 / 版本 / 报错 |
|---|---|---|---|---|
| [ ] | UA 自动识别（不误落入普通 Clash） | 不带 `?target=` 导入后能看到 **`AnyTLS + REALITY`** 节点（若看不到说明 UA 未命中 `meowx`） | | |
| [ ] | **AnyTLS + REALITY**（#24 核心验证） | YAML 含 `type: anytls` 与 `reality-opts`；TCP + 测速 + UDP 正常 | | |
| [ ] | **AnyTLS + TLS** | 自签证书为 `fingerprint:`（SHA-256），无 `skip-cert-verify: true`；能连、测速正常 | | |
| [ ] | **Snell v4 / v5 / v6** | v4（`obfs-opts`）、v5、v6（`mode: default`）均能导入、连通、测速、UDP 正常（v6 需核实内核版本，待真机确认） | | |
| [ ] | **VLESS XHTTP**（各模式）与 **VLESS Encryption** | `network: xhttp` + `xhttp-opts`、`encryption:` 正常加载；能连、测速、UDP 正常 | | |
| [ ] | **VLESS XHTTP 分离**（#12） | 节点名含「分离」，YAML 含 `xhttp-opts.download-settings`（上行走 CDN 域名、下行走 REALITY）；能连、测速正常；下行回落默认启用 PROXY protocol v2（`xver=2`），面板在线 IP 与访问日志来源 IP 显示真实客户端 IP 而非 `127.0.0.1`（待真机确认） | | |
| [ ] | **常规协议 + 自签证书固定**（VLESS / Trojan / VMess / Hy2 / SS2022 / Socks5） | 自签证书节点使用 `fingerprint:` 而非 `skip-cert-verify: true`；能连、测速、UDP 正常 | | |
| [ ] | **中转入口节点** | `Relay → Landing` 节点能连、测速正常 | | |

---

## 3. Stash（iOS / macOS / tvOS）

- **订阅链接**：
  - 自动识别：`/sub/<sub_token>`（UA 含 `Stash` 优先于通用 `Clash` 命中 `stash`）
  - 显式指定：`/sub/<sub_token>?target=stash`（Clash YAML）
- **导入步骤**：在 Stash 中「配置文件 → 从 URL 下载」粘贴订阅链接并启用。
- **按设计会被过滤、不应出现的节点**：
  - `VLESS TCP + Encryption`（#5）与 `VLESS XHTTP + Encryption`（#11）（官方支持未确认，过滤）
  - `AnyTLS + REALITY`（不支持，过滤）
  - `Snell v5`、`Snell v6`（支持未确认，过滤）

| 勾选 | 测试项 / 节点类型 | 预期行为（含参数检查） | 实测结果 | 备注 / 版本 / 报错 |
|---|---|---|---|---|
| [ ] | UA 自动识别与过滤核对 | 不带 `?target=` 导入成功；上述应过滤节点（ENC / AnyTLS+REALITY / Snell v5-v6）**均未出现** | | |
| [ ] | **VLESS XHTTP**（REALITY / TLS / None，`packet-up` / `stream-up` / `stream-one`） | `network: xhttp` + `xhttp-opts` 正常解析；能连、测速正常（各模式兼容性待真机确认） | | |
| [ ] | **VLESS XHTTP 分离**（#12） | 节点名含「分离」，YAML 含 `xhttp-opts.download-settings`（上行走 CDN 域名、下行走 REALITY）；能连、测速正常；下行回落默认启用 PROXY protocol v2（`xver=2`），面板在线 IP 与访问日志来源 IP 显示真实客户端 IP 而非 `127.0.0.1`（待真机确认） | | |
| [ ] | **Snell v4**（`obfs=http` 或 `off`） | `type: snell, version: 4` 能连、测速、UDP 正常 | | |
| [ ] | **AnyTLS + TLS** | 能连、测速正常；自签证书用 `fingerprint:` 且无 `skip-cert-verify: true`（Stash 对 `fingerprint` 证书固定兼容情况待真机确认） | | |
| [ ] | **VLESS / Trojan / VMess / Hysteria2 / SS2022** | 常规节点及自签证书节点能连、测速、UDP 正常；确认 `fingerprint:` 生效、未出现跳过证书校验 | | |
| [ ] | **中转入口节点** | `Relay → Landing` 能连、测速正常 | | |

---

## 4. Shadowrocket（iOS / macOS）

- **订阅链接**：
  - 自动识别：`/sub/<sub_token>`（UA 含 `Shadowrocket` 自动命中 `shadowrocket`）
  - 显式指定：`/sub/<sub_token>?target=shadowrocket`（Base64 编码的通用 URI 列表）
- **导入步骤**：Shadowrocket 首页右上角 `+` → 类型选「Subscribe」→ 粘贴 URL → 保存并更新订阅。
- **按设计会被过滤、不应出现的节点**：
  - `AnyTLS + REALITY`（不支持，过滤）
  - `Snell v4 / v5 / v6`（无通用 URI 标准，不输出到 Base64 URI 订阅）
  - `VLESS XHTTP 分离`（#12 上下行分离，支持未确认，过滤）
- **证书固定说明（预期差异）**：
  - `Hysteria2` 自签证书输出 `pinSHA256=<sha256>`（证书固定生效，无 `insecure=1`）；
  - `VLESS / Trojan` 自签 TLS 节点因 Shadowrocket 不支持 Xray 26.x 的 `pcs=`，按设计输出 `allowInsecure=1`；`AnyTLS` URI 按规范输出 `insecure=1`。

| 勾选 | 测试项 / 节点类型 | 预期行为（含参数检查） | 实测结果 | 备注 / 版本 / 报错 |
|---|---|---|---|---|
| [ ] | UA 自动识别与过滤核对 | 不带 `?target=` 更新成功；无 `AnyTLS + REALITY`、`Snell` 与 `VLESS XHTTP 分离` 节点 | | |
| [ ] | **VLESS XHTTP**（REALITY / TLS / None） | URI `type=xhttp&mode=...&path=...` 正常导入；能连、测速正常（`packet-up`/`stream-up`/`stream-one` 待真机确认） | | |
| [ ] | **VLESS Encryption**（TCP + ENC / XHTTP + ENC） | URI 含 `encryption=mlkem768x25519plus...`；能连、测速、UDP 正常（待真机确认具体最低版本号） | | |
| [ ] | **Hysteria2**（自签证书 + Salamander + 端口跳跃） | 节点配置中显示证书固定（`pinSHA256`）而非跳过证书校验；能连、测速、UDP 正常 | | |
| [ ] | **AnyTLS + TLS** | `anytls://` 正常导入、能连、测速正常 | | |
| [ ] | **VLESS REALITY / Trojan / VMess / SS2022（含 chacha20）/ SS AEAD / Socks5** | 全部正常导入；节点名中文/特殊字符无乱码；能连、测速、UDP 正常 | | |
| [ ] | **中转入口节点** | `Relay → Landing` 正常导入并连通 | | |

---

## 5. v2rayN / v2rayNG（可选，桌面 / Android，Xray-core 26.x）

- **订阅链接**：
  - 自动识别：`/sub/<sub_token>`（UA 含 `v2rayN` / `v2rayNG` 自动命中 `uri`）
  - 显式指定：`/sub/<sub_token>?target=v2ray` 或 `?target=uri`（Base64 URI 列表）
- **导入步骤**：订阅分组设置 → 添加订阅地址 → 更新当前订阅（需使用内置 Xray-core 26.x 的较新版本）。
- **按设计会被过滤、不应出现的节点**：
  - `AnyTLS + REALITY`（通用 Xray 客户端默认不支持，过滤）
  - `Snell v4 / v5 / v6`（Xray 不支持且无通用 URI，过滤）

| 勾选 | 测试项 / 节点类型 | 预期行为（含参数检查） | 实测结果 | 备注 / 版本 / 报错 |
|---|---|---|---|---|
| [ ] | 过滤核对 | 无 `AnyTLS + REALITY` 与 `Snell` 节点 | | |
| [ ] | **自签证书固定（`pcs=` / `pinSHA256=`）** | VLESS/Trojan 自签 TLS 节点显示 `pinnedPeerCertSha256`（来自 `pcs=`）、**无 `allowInsecure`**；Hysteria2 显示 `pinSHA256`；能正常握手连通 | | |
| [ ] | **VLESS XHTTP**（`packet-up` / `stream-up` / `stream-one` / `auto`，含 `extra`） | 参数解析完整，能连、测速正常 | | |
| [ ] | **VLESS XHTTP 分离**（#12） | 节点名含「分离」，URI `extra` 含 `downloadSettings`（上行走 CDN 域名、下行走 REALITY）；能连、测速正常 | | |
| [ ] | **VLESS Encryption**（TCP + ENC / XHTTP + ENC） | `encryption=mlkem768x25519plus...` 正常解析，能连、测速、UDP 正常 | | |
| [ ] | **常规协议**（VLESS REALITY / Trojan / VMess / SS2022 / Hy2 / AnyTLS TLS / Socks5） | 全部正常导入并连通、测速正常 | | |

---

## 6. Hiddify / sing-box（可选，跨平台 / SFI / SFA / SFM）

- **订阅链接**：
  - Hiddify：自动识别 `/sub/<sub_token>`（UA 含 `Hiddify` / `HiddifyNext` 优先于 `sing-box` 命中 `hiddify`）或显式 `?target=hiddify`
  - sing-box（SFI / SFA / SFM）：自动识别 `/sub/<sub_token>` 或显式 `?target=singbox`（均为 sing-box JSON 格式）
- **导入步骤**：点击「新建配置文件 → 从剪贴板 / URL 添加」粘贴订阅链接并连接。
- **按设计会被过滤、不应出现的节点**：
  - `VLESS XHTTP`（#8/#9/#10）、`VLESS Encryption`（#5/#11）与 `VLESS XHTTP 分离`（#12 上下行分离）（上游 sing-box JSON 不支持 XHTTP / ENC / `downloadSettings`，`singbox` 与 `hiddify` 均过滤）
  - `AnyTLS + REALITY`（不支持，过滤）；`Hiddify` 额外过滤 `AnyTLS + TLS`（支持未确认）与 `Snell v4 / v5 / v6`（不支持）

| 勾选 | 测试项 / 节点类型 | 预期行为（含参数检查） | 实测结果 | 备注 / 版本 / 报错 |
|---|---|---|---|---|
| [ ] | UA 自动识别与过滤核对 | 导入成功；XHTTP / ENC / `VLESS XHTTP 分离` 节点均未出现（Hiddify 下 AnyTLS 与 Snell 也未出现） | | |
| [ ] | **自签证书固定**（Trojan / VLESS / VMess / Hy2） | JSON 中使用 `certificate_public_key_sha256` 而非 `insecure: true`；能正常连通（Hiddify 对 `certificate_public_key_sha256` 兼容情况待真机确认） | | |
| [ ] | **常规协议**（VLESS REALITY / Trojan / VMess / SS2022 / Hy2 / Socks5） | 能连、测速、UDP 正常 | | |

---

## 7. 通用边界项（任选一台设备顺带验证）

| 勾选 | 测试项 | 操作与预期 | 实测结果 | 备注 |
|---|---|---|---|---|
| [ ] | `sub_entries` 切换 | 在用户详情将订阅入口改为「仅直连」或「仅中转」，重新拉取订阅后节点列表同步变化 | | |
| [ ] | 重置订阅令牌 | 点击「重置订阅令牌」后，旧链接返回 `404`，新链接正常更新 | | |
| [ ] | 未实现 target 回退（可选） | 访问 `?target=qx` / `loon` / `egern` 返回通用 Base64 URI 且响应头含 `X-ZProxy-Fallback: uri` | | |

---

## 8. 故障记录表（有 FAIL 时填写）

| 序号 | 客户端与版本 | 系统版本 | 节点名称 | 订阅链接形式（自动/显式） | 报错原文 / 现象 |
|---|---|---|---|---|---|
| 1 | | | | | |
| 2 | | | | | |
| 3 | | | | | |
