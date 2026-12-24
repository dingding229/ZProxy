# ZProxy 部署与运维手册

本文档面向 ZProxy 部署与运维人员，提供从零部署主控、配置外层反向代理与证书、接入服务器、日常运维、故障排查及完整配置项参考。

---

## 1. 快速开始（Docker Compose 部署主控）

ZProxy 提供前后端一体单镜像（内置 Nginx、前端静态资源、主控二进制与 Agent 发布包），默认仅监听宿主机 `127.0.0.1:8080`，由外层反代（Nginx / Caddy）负责 HTTPS 终止。

### 1.1 准备目录与 `docker-compose.yml`

```bash
mkdir -p /opt/zproxy && cd /opt/zproxy
```

创建 `docker-compose.yml`（也可直接使用仓库中的 `deploy/docker/docker-compose.yml`）。所有配置直接写在该文件中，不使用 `.env` 文件；修改后执行 `docker compose up -d` 生效：

```yaml
services:
  zproxy:
    # 可直接使用 Docker Hub 发布镜像（支持 linux/amd64、linux/arm64）：
    #   dingding229/zproxy:latest  （最新正式版，默认）
    #   dingding229/zproxy:1.0.0   （固定某个正式版）
    #   dingding229/zproxy:edge    （main 分支开发预览）
    image: dingding229/zproxy:latest
    container_name: zproxy
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      - ZPROXY_BASE_PATH=/
      - ZPROXY_HTTP_PORT=8080
      - ZPROXY_PUBLIC_URL=https://panel.example.com
      - ZPROXY_TRUSTED_PROXIES=127.0.0.1/32,::1/128
      - ZPROXY_MAX_UPLOAD=600m
    volumes:
      - zproxy_data:/var/lib/zproxy
      # 可选：挂载自定义主控配置文件（环境变量会覆盖其中对应字段，不改写原文件）
      # - ./config.yaml:/etc/zproxy/config.yaml:ro
    tmpfs:
      - /run/zproxy:size=32m
    restart: unless-stopped
    logging:
      driver: json-file
      options:
        max-size: "20m"
        max-file: "5"
    healthcheck:
      test: ["CMD-SHELL", "BP=$$(printf '%s' \"$${ZPROXY_BASE_PATH:-/}\" | sed 's#/*$$##'); wget -qO- \"http://127.0.0.1:$${ZPROXY_HTTP_PORT:-8080}$${BP}/healthz\" >/dev/null 2>&1 || exit 1"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s

volumes:
  zproxy_data:
```

> **安全加固提示**：单镜像支持以只读根文件系统（`read_only: true`）运行；只需保持 `/var/lib/zproxy` 持久化卷与 `/run/zproxy` tmpfs 可写。

### 1.2 启动主控并注册管理员

```bash
docker compose up -d
```

打开面板（默认 `http://127.0.0.1:8080/`），登录页会自动显示「初始化管理员」表单：填写授权码、自定义管理员账号与密码（至少 8 位）完成注册并自动登录。授权码验证通过后会加密保存，不用再填第二次。主控需要能访问授权服务器。

> 从源码自行构建、没有写入授权配置的版本不启用授权，改用 `docker logs zproxy | grep setup_key` 里的一次性注册 KEY 注册。

> **安全说明**：若已有安装忘记管理员密码，可执行 `docker exec -u 10001:10001 zproxy zproxy-master reset-admin` 重置为随机密码并清空全部旧会话；如需清空管理员重新进入注册流程，可执行 `docker exec -u 10001:10001 zproxy zproxy-master admin clear` 后重启主控。重新注册时必须填写这台主控原来的授权码，以免他人用别的授权码抢注。

验证主控健康检查：

```bash
curl -fsS http://127.0.0.1:8080/healthz
# 预期输出：{"ok":true}
```

### 1.2.1 授权码

正式版需要授权才能启动主控。新装时在注册页填写；从没有授权功能的版本升级后，登录后台会直接看到授权页，填入授权码后主控自动启动，**填写之前后台、用户中心和订阅都打不开**。以后在「系统设置 → 授权」查看授权信息或更换授权码；也可以在 `docker-compose.yml` 的 `environment` 里设置 `AUTHGO_LICENSE`（面板里填写的优先）。

- 只需在主控填写一次，占用一个席位；各服务器的 Agent 会自动获得授权，不用单独填写。
- 主控需要能访问授权服务器。临时断网不影响使用，页面会显示「断网可用至」的时间。
- 主控运行期间授权失效（到期、停用、断网超过宽限期）时，面板只能查看，不能修改；**各服务器按最后一次配置继续运行**，用户中心和订阅不受影响。授权恢复后自动解锁。
- 授权失效期间如果重启主控或主控所在的机器，主控无法启动，只剩登录和授权页；后台、用户中心和订阅返回 503，各服务器继续转发，但这期间不会更新配置。授权恢复后主控自动启动，不用手动重启。
- 官方镜像里的主控程序是加密的，由不加密的启动程序在授权通过后解密到内存中运行，不会写到磁盘。需要系统允许内存执行（默认的 Docker 配置即可）；如果安全策略禁止，请给容器挂载可执行的 tmpfs（如 `/dev/shm`）。
- `reset-admin`、`admin`、`db` 等命令行维护命令不需要授权，也不占席位。
- 授权失效期间不能安装或更新 Agent：安装脚本会在改动系统前停下并提示，已装的 Agent 不受影响，卸载也照常可用。
- 换机器时先停掉旧主控，席位会随之释放。授权与数据卷中的 `/var/lib/zproxy/authgo/` 绑定，不要让两台主控共用同一份数据目录，否则先启动的一台会被顶替。

### 1.3 数据目录与 `secret.key` 备份提醒

主控所有持久化数据均位于数据卷 `/var/lib/zproxy` 下：

| 路径 | 说明 |
|---|---|
| `/var/lib/zproxy/zproxy.db` | SQLite 主数据库（服务器、入站、用户、流量、设置、审计日志等） |
| `/var/lib/zproxy/secret.key` | **32 字节主密钥（权限 `0600`）**，用于加密管理员 TOTP 密钥、ACME/DNS 凭据、证书私钥、出站敏感凭据 |
| `/var/lib/zproxy/backups/` | 面板自动/手动生成的数据库备份文件（`.db.gz` / `.db`） |
| `/var/lib/zproxy/authgo/` | 授权的实例标识与离线凭据，不包含在数据库备份中 |
| `/var/lib/zproxy/logs/` | 主控持久化运行日志（`master.log`，20 MB × 10 份自动轮转压缩）与任务卡死堆栈快照（`stall-*.txt`），不包含在数据库备份中 |
| `/var/lib/zproxy/dl/agent/` | 可选的自定义 Agent 发布包覆盖目录（镜像内置包位于 `/usr/share/zproxy/dl/agent/`） |

> **重要提醒**：`secret.key` **不会**包含在数据库备份文件（`zproxy.db`）中。请务必将 `/var/lib/zproxy/secret.key` 单独离线备份到密码管理器或安全存储中：
> ```bash
> docker cp zproxy:/var/lib/zproxy/secret.key ./secret.key.bak
> chmod 600 ./secret.key.bak
> ```
> 若 `secret.key` 丢失或与数据库指纹不匹配，主控重启后**默认保留所有管理员的 TOTP 两步验证要求**（不会自动关闭 TOTP），并将无法解密的证书/DNS 凭据/出站标记为 `needs_reentry`。此时请优先将原 `secret.key` 恢复至 `/var/lib/zproxy/secret.key` 并重启主控；若原密钥确实无法找回，请通过命令行显式执行 `docker exec -u 10001:10001 zproxy zproxy-master admin reset-totp --username admin` 重置对应管理员两步验证。

### 1.4 首次登录、修改密码与开启 TOTP

1. 通过外层 HTTPS 地址（或本地隧道 `http://127.0.0.1:8080/`）打开面板，使用用户名 `admin` 与初始密码登录。
2. **立即修改密码**：进入右上角账号菜单 → 修改密码（或调用 `PUT /api/auth/password`，注意 API 写请求需携带 `X-ZProxy-Request: 1`）。
3. **强烈建议开启两步验证（TOTP）**：进入「安全设置 / TOTP」，输入当前管理员密码确认后使用认证器 App 扫描二维码并验证 6 位动态码，**妥善保存一次性恢复码（Recovery Codes）**。

---

## 2. 主控公网地址、外层反代与证书

### 2.1 配置主控公网地址（`master_url`）

服务器安装脚本与订阅链接依赖主控公网地址，可通过以下任一方式配置（面板设置优先）：

- **面板设置（推荐）**：登录面板 → **系统设置** → 填写 **主控地址（`master_url`）**（如 `https://panel.example.com` 或子路径 `https://panel.example.com/zp`）；如需独立订阅域名，同步填写 **订阅地址（`sub_url`）**（如 `https://sub.example.com`）。
- **配置文件 / 环境变量**：在 `config.yaml` 中设置 `public_url` / `sub_url`，或在 `docker-compose.yml` 中设置 `ZPROXY_PUBLIC_URL`。

> **安全校验**：`master_url` 仅允许合法的 `http://` 或 `https://` 地址，禁止包含单引号、双引号、空白或控制字符。

### 2.2 外层反向代理配置

仓库 `scripts/proxy/` 提供了可直接使用的生产级配置模板与详细说明（参见 `scripts/proxy/README.md`）：

- Nginx 模板：`scripts/proxy/nginx.conf`
- Caddy v2 模板：`scripts/proxy/Caddyfile`
- XHTTP 上下行分离专用 Nginx 模板：`scripts/proxy/xhttp-split-nginx.conf`

支持三种常见部署形态：

1. **面板与订阅同域名**：直接将 `https://panel.example.com/` 反代至 `http://127.0.0.1:8080`，`ZPROXY_BASE_PATH=/`。
2. **订阅使用独立域名（推荐）**：
   - 在外层反代为 `sub.example.com` 单独建站，**仅放行 `/sub/`**，其余路径返回 `404`（不暴露面板与 `/api/`）；
   - 在面板系统设置中将 `sub_url` 设为 `https://sub.example.com`。
3. **子路径部署（例如 `/zp/`）**：
   - 容器环境变量设置 `ZPROXY_BASE_PATH=/zp/`；
   - 外层反代将 `/zp/` **原样透传**给 `127.0.0.1:8080`（不要在外层剥离 `/zp/`），由镜像内 Nginx 统一处理 `<base href="/zp/">` 与前缀剥离。

**外层反代必须注意的 4 项配置**：
- **WebSocket 与 SSE**：开启 `proxy_http_version 1.1`、`Upgrade`/`Connection` 头、`proxy_read_timeout 3600s` 以及 `proxy_buffering off`（Caddy 使用 `flush_interval -1`），确保 `/api/agent/ws` 与 `/api/nodes/{id}/logs` 实时流不被缓冲断开。
- **上传大小**：设置 `client_max_body_size 600m` 与 `proxy_request_buffering off`（备份恢复支持最大 512 MiB）。
- **`trusted_proxies` 与 Cloudflare 回源开关**：主控默认开启「自动识别本机/容器网桥」（`trusted_proxies_auto`），自动信任本机回环与容器所在 Docker 网段；**Cloudflare 回源 IP 段（`trusted_proxies_cloudflare`）默认关闭**，仅当站点确实部署在 Cloudflare 后面时在「系统设置」开启。主控支持定期自动更新 Cloudflare 官方回源网段（默认每天一次，可在设置页切换为每周或关闭，亦支持点击「立即更新」与展开查看当前全部网段；即使尚未开启信任开关，后台仍会按周期更新列表以便开关打开时直接生效，更新失败或安全校验异常时保留上一次有效列表并记录告警）。其它位置的外层反代（例如独立网关机器）请把 IP/CIDR 写入 `ZPROXY_TRUSTED_PROXIES` 或在设置页「额外可信地址」中填写；设置页修改即时生效，无需重启。
- **访问日志脱敏**：复用 `scripts/proxy/nginx.conf` 中的 `map $uri $zproxy_redacted_uri` 与 `map $http_referer $zproxy_redacted_referer`，仅记录规范化路径（将 `/sub/<token>` 与 `/s/<token>` 脱敏为 `***`）与 Referer 来源主机，不写原始查询串与完整 Referer 路径。
- **服务器 TLS / Reality「偷自己」证书管理**：支持 Cloudflare DNS-01 ACME 自动签发/续期与手动上传证书；除 TLS 入站外，Reality 入站也可选择「偷自己」模式直接复用证书库中的证书（Agent 在本机回环地址启动内置 TLS 1.3 + H2 诱饵站点，不对外暴露额外端口，证书续签后自动重新下发）。
- **彻底卸载**：面板服务器详情页展示的一键卸载命令默认携带 `uninstall --purge`，会一并清理配置、数据与日志目录。

### 2.3 服务器 TLS 证书管理（E4）

代理入站（如 VLESS+TLS、Trojan、Hysteria2、AnyTLS）所需的 TLS 证书由主控集中管理并自动下发到服务器：

- **Cloudflare DNS-01 自动申请与续期（推荐）**：
  1. 在 Cloudflare 控制台创建仅具备目标域名 `Zone:DNS:Edit` 权限的 API Token；
  2. 进入面板 **证书管理 → DNS 凭据** 添加 Cloudflare 凭据并点击「验证」；
  3. 在 **ACME 设置** 中配置邮箱与 CA（Let's Encrypt 生产/测试环境）；
  4. 新建 ACME 证书（支持泛域名 `*.example.com`），主控自动完成签发并在到期前自动续期推送。
- **自带证书上传 / 自签证书**：
  - 在 **证书管理** 中可直接上传现有 PEM 格式证书与私钥，或一键生成自签证书（适合测试环境）。

---

## 3. 添加与管理被控端服务器（Agent）

### 3.1 面板创建服务器并执行安装脚本

1. 进入面板 **服务器 → 新建服务器**，填写服务器名称、用户连接地址（IP 或域名；IPLC / NAT 服务器填服务商给的入口 IP，见 §3.4）并保存。
2. 创建成功后复制卡片中的一键安装命令（令牌仅在创建与轮换时完整展示，服务器详情页中以 `<NODE_TOKEN>` 占位）。
3. 在目标 Linux 服务器（支持 Debian/Ubuntu 等 **systemd** 系统、Alpine 等 **OpenRC** 系统，以及 **OpenWrt 22.03+（procd）**；支持 `amd64` / `arm64`）上以 `root` 或 `sudo` 执行：

```sh
# 标准安装（自动识别架构与 systemd / OpenRC / OpenWrt procd，校验二进制 SHA-256 与 Ed25519 签名）
curl -fsSL https://panel.example.com/dl/install-agent.sh | sudo sh -s -- --token <NODE_TOKEN>
```

常用安装选项：

```sh
# Snell v5/v6（snell-server v5.0.1 / v6.0.0）已直接内置于 Agent 二进制，安装完成后开箱可用。

# 指定安装版本 / 强制覆盖已有 config.yaml / 主控使用自签证书时：
curl -fsSLk https://panel.example.com/dl/install-agent.sh | sudo sh -s -- --token <NODE_TOKEN> --version v1.0.0 --force --insecure
```

> **幂等重装**：在已安装服务器上重复执行安装命令会安全更新二进制并重启服务，默认保留已有 `/etc/zproxy-agent/config.yaml`（传入 `--force` 才会覆盖配置）。

### 3.1.1 `nftables` 依赖说明

- **为什么需要 `nftables`**：Snell 独立进程的逐用户流量统计、逐用户限速/并发上限、来源 IP 屏蔽、Hysteria2 端口跳跃与端口防护均依赖内核 `nftables`（仅操作 ZProxy 自有的 `inet zproxy*` 表，绝不修改或清空系统原有防火墙规则）。
- **自动安装行为**：在普通 Linux（systemd / OpenRC）上执行一键安装脚本时，若未检测到 `nft` 命令，脚本会按系统包管理器（`apt-get` / `dnf` / `yum` / `apk` / `zypper` / `pacman`）自动安装 `nftables` 命令行工具，**不会**启用或启动发行版 `nftables` 服务；若安装失败仅给出警告与手动安装命令，不中断 Agent 安装。
- **缺失提示与恢复**：若服务器未安装 `nftables` 且启用了 Snell 入站，面板概览「待处理事项」与服务器详情页会醒目提示「缺少 nftables，Snell 流量未计入用户」并附安装命令。
  - **Agent `1.0.5+`**：管理员事后手动安装 `nftables` 后，Agent 会按退避（起始 30 秒，上限 5 分钟）自动检测并恢复 Snell 端口计数、限速、审计与嗅探（以及 Hysteria2 端口跳跃），无需重启 Agent 或重新下发配置（恢复前的字节不会补记或重复计）。若同时启用了来源 IP 屏蔽、名单拦截或端口防护，安装完成后请重启 Agent 或在面板重新下发配置使其生效。
  - **Agent 低于 `1.0.5`（或版本未知）**：安装 `nftables` 后需重启 Agent（systemd：`systemctl restart zproxy-agent`；OpenRC：`rc-service zproxy-agent restart`；OpenWrt：`/etc/init.d/zproxy-agent restart`）或重新下发配置后恢复计量。

### 3.2 服务管理（systemd、OpenRC 与 OpenWrt procd）

- **Debian / Ubuntu / Rocky 等（systemd）**：
  ```bash
  systemctl status zproxy-agent
  systemctl restart zproxy-agent
  journalctl -u zproxy-agent -n 100 --no-pager
  ```
- **Alpine Linux（OpenRC）**：
  ```sh
  rc-service zproxy-agent status
  rc-service zproxy-agent restart
  tail -n 100 /var/log/zproxy-agent/agent.log
  ```
- **OpenWrt（procd）**：
  ```sh
  /etc/init.d/zproxy-agent status
  /etc/init.d/zproxy-agent restart
  logread -e zproxy-agent
  tail -n 100 /var/log/zproxy-agent/agent.log
  ```

### 3.2.1 OpenWrt 原生安装说明（procd，无需 Docker）

- **支持版本与架构**：要求 **OpenWrt 22.03 及以上**（内置 `fw4` / `nftables`），仅支持 **`x86_64`（`amd64`）与 `aarch64`（`arm64`）** 架构（软路由 / ARM64 路由器，如 NanoPi / 树莓派 / x86 软路由）；其他架构（如 MIPS / ARMv7）安装脚本会直接报错退出。
- **安装命令与依赖**：
  - OpenWrt 默认未安装 `curl` 与 `openssl-util`，可直接在面板选择 **OpenWrt** 模式复制 `wget` 一键安装命令；脚本在 `procd` 环境下会自动检测包管理器（OpenWrt 22.03–24.10 使用 `opkg`，OpenWrt 25.12+ 使用 `apk`），按需自动安装 `ca-bundle` 与 `openssl-util` 并完成 Ed25519 签名校验（使用 `openssl base64 -d -A` 解码，不依赖 BusyBox `base64` applet）：
    ```sh
    wget -O - 'https://panel.example.com/dl/install-agent.sh' | sh -s -- --token '<NODE_TOKEN>'
    ```
  - 彻底卸载：`wget -O - 'https://panel.example.com/dl/install-agent.sh' | sh -s -- uninstall --purge`。
- **防火墙与 `fw4` 兼容**：Agent 仅操作独立的 `inet zproxy` / `inet zproxy_ipblock` / `inet zproxy_iplist` / `inet zproxy_portguard` 表，绝不修改或清空 OpenWrt 的 `inet fw4` 表；若精简固件未安装 `nft`，相关内核规则功能不会生效，并记入日志。
- **Snell 支持与运行原理**：官方 `snell-server` v5/v6 依赖 glibc，Agent 已随 `snell_bundled` 构建嵌入一套最小 Debian 12 glibc 运行时（压缩约 2 MiB，仅在 OpenWrt 节点上按需释放约 5.2 MiB 至 `/usr/local/lib/zproxy-agent/glibc/`），并通过 `ld-linux-*.so.* --library-path` 隔离启动 `snell-server`（不修改系统 `/lib`，不依赖 `opkg` 安装 glibc），所有协议（含 Snell v5/v6、VLESS、Trojan、VMess、SS2022、Hysteria2、AnyTLS、SOCKS5）与端口转发均开箱可用；运行库来源、版本与 LGPL 源码获取方式见 [docs/THIRD_PARTY.md](THIRD_PARTY.md)。
- **Snell 流量协议识别（BitTorrent 等，需 Agent 1.0.2+）内核要求**：
  - **TCP 协议识别（`snell.sniff.v1`）**：需要 `nftables`（`nft`）及常规 `CAP_NET_ADMIN`（支持 `redirect` 与 `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST`），主流 Linux 发行版开箱可用。
  - **UDP 协议识别（`snell.sniff_udp.v1`，uTP / DHT）**：额外需要内核支持 `nft_tproxy`（或 `xt_TPROXY`）、`IP_TRANSPARENT` / `IP_RECVORIGDSTADDR` 与策略路由（`ip rule` / `ip route`，使用路由表 `158` 与 `fwmark 0x5a500002`）。若容器或宿主机内核未启用 TPROXY / 策略路由，Agent 启动探测后会自动仅启用 TCP 协议识别并记录一条 `Info` 日志，服务器详情页将标注「仅 TCP（UDP TPROXY 不可用）」。
- **存储与内存建议**：建议路由器剩余可用 Overlay / 存储空间 **≥ 64 MiB**（Agent 二进制、在线升级 `.prev` 备份、Snell 二进制与 5.2 MiB 最小 glibc 运行时共需约 50–55 MiB，另留日志与流量队列空间），可用内存 **≥ 128 MiB**（Agent 启动自动按内存设置 `GOMEMLIMIT` 软上限）。

### 3.3 防火墙端口放行说明

安装脚本**不会**自动修改防火墙规则，请按以下原则手动放行：

- **管理通道**：Agent 主动向主控发起出站 HTTPS/WSS 连接，**服务器无需开放任何管理入站端口**。
- **代理入站端口**：放行面板中为该服务器配置的各代理入站端口：
  - VLESS / Trojan / VMess / AnyTLS / SOCKS5：放行对应 **TCP** 端口（若启用 UDP 中继或 SOCKS5 UDP，同时放行 **UDP**）；
  - Shadowsocks-2022 / Snell：放行对应 **TCP + UDP** 端口；
  - Hysteria2：放行对应 **UDP** 端口（含端口跳跃范围，如有配置）；
  - 端口转发（Forwards）：放行转发监听的 TCP/UDP 端口。

### 3.4 IPLC / NAT 端口映射服务器

对于 IPLC 专线、NAT VPS 或入口与出口 IP/端口分离的服务器，可按以下方式配置：

1. **入口端口映射（`public_port`）**：
   - 将服务器的 **用户连接地址（`address`）** 设为服务商给的入口 IP/域名（不需要是服务器自己的公网 IP）；不要填到「中转专用地址」，那一项只影响其他服务器中转到本机。
   - 在入站或转发的高级选项中填写 **对外端口（`public_port`）** 为入口映射端口（如 `21080`），监听端口（`port`）保持为服务器实际监听端口（如 `11080`）；留空或填 `0` 表示与监听端口一致。
   - Agent 始终按真实监听端口（`port`）启动服务，端口冲突检查也按监听端口执行；订阅、客户端配置与分享链接自动使用 `address + public_port`。
   - **上游服务器中转目标规则**：其他服务器通过 `relay_inbound_id` 或 `relay_forward_id` 中转到该服务器时，若目标服务器填写了 **中转专用地址（`relay_address`）**（直连服务器或内网专线），自动连接 `relay_address + 监听端口`；未填写 `relay_address` 时，自动连接 `address + 对外端口`。
2. **出口 IP（`egress_ips`）**：
   - 当服务器访问外网或落地机时对方看到的源 IP 与 `address`、`relay_address` 不同（或存在多出口/内网对等 IP），可在服务器编辑弹窗的 **出口 IP（`egress_ips`）** 中填写（支持多个 IPv4/IPv6，逗号或换行分隔，保存时自动规范化去重）。
   - Agent 每 30 分钟访问 `https://cloudflare.com/cdn-cgi/trace` 自动检测公网出口 IP，并在服务器详情页显示为 **检测到的出口 IP（`reported_ipv4` / `reported_ipv6`）**；手工填写的 `egress_ips` 与检测结果取并集，一并加入全服务器 IP 封禁自动白名单、受保护前缀列表以及订阅泄露检测的本方服务器排除列表。
3. **没有安装 Agent 的外部入口（如 `nftables` 转发）**：
   - 当外部服务器无法或不需要安装 Agent，仅通过 `nftables` 等将外部端口转发到本系统某台服务器的入站（或已有中转转发的监听端口）时，可在面板对应 **入站详情** 或 **转发详情** 页的 **「外部入口」** 卡片中添加外部入口（支持同一目标添加多个外部入口，保留原有直连与中转不变）。
   - 填写外部入口名称、外部地址（域名、IPv4 或 IPv6）与外部端口（Snell / SS2022 ChaCha20 等端口段类入站填写外部起始端口，系统按用户端口偏移自动换算并校验整段不超过 `65535`）。
   - 弹窗与卡片内可直接展开并复制 **`nftables` 转发命令**（自动优先使用目标服务器的中转专用地址，其次使用用户连接地址；端口段逐端口生成映射，避免打乱用户端口顺序）。执行前请核对目标地址与端口，并确认外部服务器已开启内核 IP 转发（`net.ipv4.ip_forward=1` 或 `net.ipv6.conf.all.forwarding=1`）。
   - 若外部服务器开启了源地址伪装（MASQUERADE/SNAT）：外部地址为 IP 时会自动加入目标服务器的在线 IP 排除列表与防误封白名单；若出口 IP 与外部地址不同（或外部地址为域名、有多出口 IP），可在「转发源 IP」折叠栏中补充填写。
   - 新增外部入口后会自动生成一条 **「外部」** 类型的订阅节点，在 **套餐管理** 中勾选分配即可下发给用户（即使套餐只分配外部入口、未分配直连或中转节点，用户仍能正常连接落地入站且订阅中不会出现直连节点）。

### 3.5 卸载 Agent

```sh
# 卸载服务与二进制，保留 /etc/zproxy-agent、/var/lib/zproxy-agent 与日志
curl -fsSL https://panel.example.com/dl/install-agent.sh | sudo sh -s -- uninstall

# 彻底卸载并删除所有配置、数据、日志及 snell-server 二进制
curl -fsSL https://panel.example.com/dl/install-agent.sh | sudo sh -s -- uninstall --purge
```

---

## 4. 日常运维

### 4.1 查看主控日志、问题库与诊断包

- **主控运行日志**：
  - 默认同时输出到标准输出（`docker logs -f zproxy`）与 `<data_dir>/logs/master.log`（JSON 格式，20 MB × 10 份 / 30 天压缩轮转，容器重启不丢失）。
  - 主控与内外层 Nginx 均自动对 `/sub/<token>`、密码、令牌、私钥与敏感 query 参数脱敏，不会落盘明文凭据。
  - 在面板 **日志** 页可集中查看 **运行问题**（主控/服务器/网页 Warn/Error 归并库）、**主控日志**（支持按级别/关键字/请求编号筛选与实时刷新）、**后台任务**（看门狗状态与耗时）与 **操作记录**；右上角可一键下载脱敏 **诊断包（`diagnostics.zip`）**，系统设置中可开启 30 分钟临时调试日志。
- **服务器实时日志（SSE）**：
  - 在面板 **服务器详情 → 实时日志** 页签可实时查看服务器的 **运行日志（`agent`）** 与 **代理访问日志（`access`）**（对应接口 `GET /api/nodes/{id}/logs?source=agent|access&lines=200`）。
  - 访问日志需在对应入站配置中显式开启 `access_log: true`（默认关闭）。
  - 节点本地日志文件默认位于：
    - 运行日志：`/var/log/zproxy-agent/agent.log`
    - 访问日志：`/var/log/zproxy-agent/access.log`

### 4.2 备份与恢复（F3）

- **数据库导出/导入**：`db dump` 的导出目录包含密码哈希、令牌和密钥材料，请按敏感备份妥善保管并限制访问权限；`db restore` 会用导出内容覆盖 `access_rules` 与 `settings` 两张迁移种子表。
- **自动与手动备份**：
  - 在面板 **系统设置 → 备份管理** 开启定时备份（可配置每日备份时间与保留份数，默认保留 7 份），或随时点击「立即备份」并下载 `.db` 文件。
  - 备份文件存储在 `/var/lib/zproxy/backups/`，使用 SQLite 在线热备，不影响服务运行。
- **数据库恢复**：
  - 在面板上传 `.db` 备份文件（最大 512 MiB）执行在线恢复，主控由跨进程 `flock` 恢复锁保护，顺序进入各维护屏障（在途 HTTP 读/写请求、批量任务等，**每个屏障各自设置 30 秒排空上限**，非全流程总 30 秒），校验完整性后原子切换数据库并重连节点。
  - 若迁移到新机器恢复备份，**请先还原原机器的 `/var/lib/zproxy/secret.key`（权限 `0600`）**，再导入数据库备份，以确保 TOTP、证书私钥、DNS 凭据与出站密码无需重新录入。

### 4.3 Agent 独立更新、升级与回滚

ZProxy 主控与 Agent 采用独立版本号（首个正式版本均为 `1.0.0`）：
- **无需更换主控镜像即可获取新版本 Agent**：主控默认每 6 小时从发布源（固定为 GitHub Releases `https://github.com/dingding229/ZProxy/releases`，可在系统设置配置下载代理 `agent_release_proxy`）检查并拉取 `agent-v*` 版本，使用内置 Ed25519 公钥严格验签后落盘至 `/var/lib/zproxy/dl/agent/<ver>/`；也可在面板点击「检查更新」（`POST /api/agent-releases/check`）立即拉取。
- **灰度升级与自动回滚**：支持单节点金丝雀升级与批量升级、连接平滑排空以及 5 分钟崩溃自动回滚（`1.x` 后续版本的在线升级请先升级主控，再通过面板分批升级节点 Agent）。

### 4.4 管理员账号应急解锁与重置

所有应急子命令均在主控容器（或主控宿主机）内直接操作数据库，执行前确认配置文件路径（容器内一般为 `/etc/zproxy/config.yaml` 或 `/run/zproxy/config.yaml`）：

```bash
# 1. 管理员因连续输错密码被临时锁定时立即解锁
docker exec -u 10001:10001 zproxy zproxy-master admin unlock --username admin

# 2. 管理员丢失 TOTP 设备且恢复码用尽时关闭 TOTP
docker exec -u 10001:10001 zproxy zproxy-master admin reset-totp --username admin

# 3. 忘记管理员密码时重置为随机新密码（打印到终端）
docker exec -u 10001:10001 zproxy zproxy-master reset-admin

# 4. 忘记自定义后台路径（admin_path）时重置为 /（重置后需重启主控容器）
docker exec -u 10001:10001 zproxy zproxy-master reset-admin-path && docker restart zproxy
```

> **说明**：容器内主控以 `uid=10001` 运行，应急命令必须通过 `-u 10001:10001` 执行（若以 `root` 运行且数据目录/数据库属主非 `root`，程序将拒绝打开 SQLite 并提示正确命令，防止 WAL/SHM 属主变为 `root` 导致主控报 `SQLITE_READONLY`）。在只读根文件系统容器下若 `/etc/zproxy/config.yaml` 不存在，子命令会自动回退读取 `/run/zproxy/config.yaml`。

### 4.5 低内存部署（128 MiB / 256 MiB）

ZProxy 主控与 Agent 启动时自动检测容器 cgroup v2/v1 或宿主机内存，在未显式设置 `GOMEMLIMIT` 时按规模设置 Go 运行时软内存上限（≤512 MiB 取 75%、下限 **64 MiB**；>512 MiB 取 80%、上限 2 GiB），并在备份、规则更新或下载等大内存操作后节流触发 `debug.FreeOSMemory()` 归还空闲内存。

**实测参考（`lowmem1` 端到端回归，50 用户 × 6 协议 / 60 并发长连接 / ≥5 MB/s 持续吞吐，穿插热更新、备份恢复、国家 IP 名单下发与 Agent 无缝升级）**：

| 部署形态 | 容器内存硬限（无 Swap） | 自动 `GOMEMLIMIT` | 实测结果 |
|---|---|---|---|
| 主控 + Agent 同机单容器 | `256m`（15 分钟持续负载） | 192 MiB | 0 OOM、非升级窗口 0 断连、峰值工作集 RSS < 85% |
| 主控 + Agent 同机单容器 | `128m`（2 分钟持续负载） | 96 MiB | 0 OOM、非升级窗口 0 断连 |
| Agent 独立节点容器 | `128m`（2 分钟持续负载） | 96 MiB | 0 OOM、非升级窗口 0 断连 |

**小内存机器部署建议**：
- **256 MiB 容器 / VPS**：适合主控单镜像部署或轻量同机部署；可直接在 `docker-compose.yml` 为主控服务加 `mem_limit: 256m`，无需手动调优 `GOMEMLIMIT`。
- **128 MiB 容器 / VPS**：适合纯被控端 Agent 节点（空载 cgroup 内存约 9.5 MB，1000 条静默 TCP 连接约 56 MB RSS）；若主控与 Agent 同机运行在 128 MiB 下，建议避开并发全量诊断包/大备份同时触发，或为系统保留少量 swap 缓冲瞬时峰值。
- **健康检查注意**：开启首页伪装时，`/healthz` 须同时满足真实 TCP 对端与解析后的客户端 IP 均为回环地址才返回 `200 ok`，请保留容器内 `127.0.0.1:8080/healthz` 探针，不要从外网探活。

### 4.6 SOCKS5 UDP 端口放行、访问控制模式与安装验签

- **SOCKS5 UDP 单端口复用与防火墙放行**：
  - 开启 UDP 的 SOCKS5 入站默认复用与 TCP 入站同号的单个 UDP 端口（也可自定义 `udp_port`）；节点开启端口防护（PortGuard）时会自动放行该 UDP 端口，云服务器安全组/外部防火墙只需放行这一个 UDP 端口。
  - 若同 IP 下存在多个客户端同时以 `0.0.0.0:0` 发起 `UDP ASSOCIATE` 的歧义场景，请在入站设置中配置受控小范围的 `udp_fallback_port_start` / `udp_fallback_port_end`（`1024..65535`，上限 256 个端口），PortGuard 与外部防火墙同步放行该 UDP 范围。若已开启 PortGuard 但未配置回退范围，歧义关联会明确返回 SOCKS5 `0x01` 错误而非黑洞丢包。
- **访问控制模式（`strict` / `remote_dns_compat`）**：
  - 默认启用**严格模式（`strict`）**，防止经代理出站绕过目的地址访问控制规则；
  - 若业务确需依赖远端代理节点解析域名（例如访问上游内网域名），可在面板「访问控制」设置中切换为**远端 DNS 兼容模式（`remote_dns_compat`）**。
- **Agent 安装脚本默认强验签**：
  - `install-agent.sh` 默认使用内置 Ed25519 公钥校验安装包签名，缺少公钥时失败关闭；仅在自建或测试环境确需跳过验签时，显式传入 `--skip-sig-verify`。

### 4.7 已知限制（v1.0.0）

- **分段写入中途失败可能重复计数（R5-02）**：节点长期离线触发多分段溢写时，若写入第 2 个及以上分段中途遭遇磁盘满或 I/O 失败，旧分段与内存尾短时并存可能导致重复计数；可通过 Agent 持久化告警、`error_logs` 与用户日账核对发现。
- **同小时新增授权的迟报归属（R5-05）**：同一 UTC 小时内新增套餐入站或节点授权时，该小时内早于授权时刻的离线迟报流量会按整小时桶归入新授权；可通过变更历史与小时流量明细比对确认。
- **仅保证整小时时区的周期边界（R5-06）**：套餐按日/月周期边界仅保证在整小时偏移的标准 IANA 时区精确对齐，半小时或 45 分钟偏移时区可能存在边界偏差；可在系统设置核对时区。
- **升级原子写 `rename` 后目录同步失败的歧义（R5-09）**：升级二进制或状态文件完成原子 `rename` 后若紧接着发生目录 `fsync` 失败或掉电，重启后可能出现状态与磁盘版本短暂歧义；可通过 Agent 启动日志与面板版本号核对发现。
- **数据库恢复期间并发导出诊断包（R5-10）**：在线恢复切库瞬间并发导出 `diagnostics.zip`，包内快照可能混杂恢复前后状态或读取报错；建议在恢复完成并重新登录后再导出。
- **Agent 升级瞬间 SOCKS5 UDP 回退端口跨代（R5-12）**：平滑升级后新进程不继承旧进程的独占回退端口租约表；在升级保护期内、回退端口范围较小且同一公网 IP 有多个用户时，旧关联的迟到 UDP 包可能被新分配的关联当成首包，造成个别报文错投与流量归属偏差；可通过 Agent 日志中的 `socks5 cross-generation udp fallback port allocated` ERROR 发现，建议给 SOCKS5 回退端口配置足够大的范围。
- **磁盘故障时升级交接末批流量（R5-13）**：平滑升级交接末批排空流量时若磁盘满或写盘失败，末批未落盘增量可能无法交给新进程；可通过 Agent 升级日志与 `error_logs` 告警发现。
- **策略事件队列极端溢出后不自动断开既有长连接（R5-14）**：单节点策略 worker 卡顿且短时间涌入超过 4096 条 `online_ip.kick` 等事件触发队列溢出重同步时，重连后的全量 `online_ip.policy` 会阻止被踢 IP 的新连接，但不会自动断开溢出前已建立的存量长连接；可通过 Agent 错误日志 `policy event queue overflow, triggering session resync` 及面板连接列表发现，人工断开或再次踢出即可清理。
- **访问控制状态为「已下发」而非「已生效」（R5-15）**：节点详情页的访问控制 rev 仅反映主控已下发并与主配置版本对齐，不代表独立 `access_rules.apply` 已在内核实时生效；可通过访问规则命中日志与测试匹配核实。
- **长期离线大积压的流量分段内存峰值（R5-17）**：长时间离线产生大规模按批溢写分段后，全段读回检查会产生高于稳态估算的瞬时内存峰值；小内存节点可通过容器内存监控与 Agent 队列指标观测。
- **用量清零仅清已入账余额**：手动或批量「重置用量」仅清零当前周期已入账余额并记录截止水位，清零前已在节点产生但尚未上报的同小时在途/离线流量仍可能受时间桶边界影响；可通过用户用量明细与审计日志核对。
- **从 Agent 1.1.0 及更早版本升级时可能有少量连接失败**：服务器 CPU 繁忙时升级，切换的几秒内可能有少量新建的 UDP 转发、SOCKS5 UDP、SS2022 或 VLESS 连接失败，重连即可恢复。切换由升级前正在运行的版本执行，因此修复从装上新版之后的**下一次**升级开始生效；首次升级建议在低峰期进行。
- **开启 PortGuard 且未配置 SOCKS5 回退端口范围时的升级影响**：升级后约 30 秒起，新的 SOCKS5 UDP 关联可能被拒绝；使用 SOCKS5 UDP 的服务器建议配置回退端口范围。
- **OpenRC / procd 系统升级时多等 1.5 秒**：这两类系统先停旧进程再启动新进程，VLESS、VMess、Trojan 等入站停止时会多等约 1.5 秒。
- **Agent 入站不使用 MPTCP**：为了升级时把新连接交给新进程，Agent 监听端口固定使用普通 TCP；支持 MPTCP 的客户端会自动回退到普通 TCP。

---

## 5. 故障排查

### 5.0 面板提示「授权无效」或无法修改配置

打开「系统设置 → 授权」查看原因：
- **席位已满**：旧主控还占着席位，停掉旧主控或在授权用户中心释放后重试。
- **已被另一个主控进程接管**：同一份数据目录被两个主控使用，停掉多余的一个，再重启本主控。
- **提示「主控启动失败，正在自动重试」**：授权有效但加密的主控没能启动，执行 `docker logs zproxy` 查看原因。
- **连不上授权服务器**：检查主控的 DNS、防火墙和系统时间。
- 安装 Agent 时提示「主控授权无效」：先在主控处理授权，再重新运行安装命令；提示「无法向主控确认授权」时，检查节点令牌、服务器是否已停用以及主控能否访问。
- 服务器详情显示「主控没有提供授权」：Agent 比主控新，请先升级主控。

### 5.1 服务器不上线（Offline）

1. **检查 Agent 服务状态与日志**：
   - systemd：`systemctl status zproxy-agent && journalctl -u zproxy-agent -n 50 --no-pager`
   - OpenRC：`rc-service zproxy-agent status && tail -n 50 /var/log/zproxy-agent/agent.log`
2. **核对主控地址与令牌**：检查 `/etc/zproxy-agent/config.yaml` 中的 `master_url`（含子路径）和 `token` 是否与面板一致，注意是否被轮换过令牌。
3. **测试网络与 TLS 连通性**：在节点执行 `curl -Iv <master_url>/healthz`，排查 DNS 解析、证书链不完整、或自签证书未开 `insecure_skip_verify: true`。
4. **检查外层反代 WebSocket 配置**：确认外层 Nginx/Caddy 已配置 `Upgrade` / `Connection` 与较长 `proxy_read_timeout`（如 `3600s`），避免 `/api/agent/ws` 握手返回 `400`/`426`/`502`。
5. **检查节点时间偏差**：节点与主控时间偏差过大可能导致 TLS 握手失败，参见 §5.4。

### 5.2 订阅拉不到（404 / 403 / 空节点）

1. **确认 `sub_url` 与反代路由**：若配置了独立订阅域名，检查外层反代是否正确放行 `/sub/` 并转发至 `127.0.0.1:8080`；子路径部署时确认路径包含 `ZPROXY_BASE_PATH`（如 `/zp/sub/<token>`）。
2. **检查用户状态与限额**：在面板确认该用户未被禁用、未过期、未超出总流量上限，且已关联至少一个启用中的入站。
3. **核对订阅令牌**：确认未在面板执行过「重置订阅令牌」导致旧链接失效。
4. **查看主控与外层反代日志**：检查对应请求的 HTTP 状态码（日志中路径已脱敏为 `/sub/***`），定位是反代拦截还是主控返回 404。

### 5.3 证书申请或续期失败（ACME / DNS-01）

1. **查看证书错误详情**：在面板 **证书管理** 查看该证书的 `last_error` 字段与任务日志。
2. **验证 DNS 凭据权限**：在 **DNS 凭据** 页面点击「验证」，确认 Cloudflare API Token 未过期且包含对应域名的 `Zone:DNS:Edit` 权限。
3. **检查公网权威 DNS 与外网连通性**：确认主控服务器能访问 ACME CA（如 `acme-v02.api.letsencrypt.org`）与 Cloudflare API（`api.cloudflare.com`），且域名 NS 记录指向 Cloudflare。
4. **排查 `secret.key` 变动**：若证书或 DNS 凭据标记为 `needs_reentry`，说明主控 `secret.key` 发生过变更或丢失，需重新录入 DNS 凭据后再触发续期。
5. **注意 CA 速率限制**：反复失败前建议先切换 ACME 测试环境（Staging）排障，确认成功后再切回生产 CA。

### 5.4 服务器时间不同步

1. **检查主控与节点当前 UTC 时间**：在主控与节点分别执行 `date -u`，确认时间差在 30 秒以内（TOTP 校验、TLS 证书有效期、流量小时聚合与升级确认窗口均依赖准确时钟）。
2. **检查 NTP 同步状态**：
   - systemd：`timedatectl status`（确认 `System clock synchronized: yes`）；
   - Alpine：`rc-service chronyd status` 或 `ntpd -q -p pool.ntp.org`。
3. **开启自动校时**：在 Debian/Ubuntu 启用 `systemd-timesyncd` 或 `chrony`；在 Alpine 安装并启用 `chrony`。
4. **验证容器时区与宿主机时钟**：Docker 容器共享宿主机内核时钟，校准宿主机 NTP 即可生效；如需统一日志显示时区，可在 `docker-compose.yml` 设置 `TZ=Asia/Shanghai`。

### 5.5 sing-box / Hiddify 手写 VMess 配置无法连接

sing-box / Hiddify 手写 VMess 配置时 `security` 不要用 `auto` 或 `none`/`zero`，用 `aes-128-gcm` 或 `chacha20-poly1305`；通过订阅导入的配置已自动处理。

---

## 6. 配置项总表

以下字段均直接对应代码定义（`internal/master/config/config.go`、`internal/agent/config/config.go`、`internal/logx/logx.go` 与 `deploy/docker/entrypoint.sh`）。

### 6.1 主控 `config.yaml`（`/etc/zproxy/config.yaml`）

| 配置项 | 类型 | 默认值 | 对应环境变量 | 说明 |
|---|---|---|---|---|
| `listen` | string | `127.0.0.1:8080`（单镜像内为 `127.0.0.1:8081`） | `ZPROXY_LISTEN` | 主控 Go 进程 HTTP 监听地址 |
| `base_path` | string | `/` | `ZPROXY_BASE_PATH` | 子路径前缀（如 `/zp`），用于拼接外部链接与 Cookie Path |
| `public_url` | string | `""` | `ZPROXY_PUBLIC_URL` | 主控公网地址（不含 `base_path`），用于生成安装命令与订阅链接 |
| `sub_url` | string | `""` | — | 可选独立订阅域名（如 `https://sub.example.com`），空则复用 `public_url` |
| `database.driver` | string | `sqlite` | 当前仅支持 SQLite；填写 `postgres` 将明确报错「尚未支持 PostgreSQL」。 |
| `data_dir` | string | `/var/lib/zproxy` | — | SQLite 数据库、`secret.key`、备份与自定义下载包目录 |
| `trusted_proxies` | []string | `["127.0.0.1/32", "::1/128"]` | `ZPROXY_TRUSTED_PROXIES`（逗号分隔） | 可信外层反代 IP/CIDR（回环地址始终受信任） |
| `trusted_proxies_auto` | bool | `true` | `ZPROXY_TRUSTED_PROXIES_AUTO`（`false`/`0` 关闭） | 启动默认是否自动识别本机私有网卡子网（Docker 网段）；Cloudflare 回源段由独立的 `trusted_proxies_cloudflare` 开关控制（默认关闭） |
| `session_ttl` | duration | `168h` | — | 管理员登录会话有效期 |
| `log.level` | string | `info` | — | 日志级别：`debug` / `info` / `warn` / `error` |
| `log.output` | string | `stdout` | — | 输出目标：`stdout` 或 `file`（仅填 `log.file` 时自动视为 `file`） |
| `log.format` | string | `json` | — | 日志格式：`json` 或 `text` |
| `log.file` | string | `/var/log/zproxy/master.log` | — | `output=file` 时的日志文件路径（同时镜像输出到 stderr） |
| `log.max_size_mb` | int | `50` | — | 单日志文件轮转大小阈值（MB） |
| `log.max_backups` | int | `5` | — | 保留的历史轮转文件数量 |
| `log.max_age_days` | int | `30` | — | 历史轮转文件最长保留天数（自动 gzip 压缩） |

**单镜像额外环境变量**（由 `deploy/docker/entrypoint.sh` 读取）：

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `ZPROXY_HTTP_PORT` | `8080` | 镜像内 Nginx 对外监听端口 |
| `ZPROXY_MAX_UPLOAD` | `600m` | 镜像内 Nginx `client_max_body_size` |
| `ZPROXY_MASTER_UPSTREAM` | `127.0.0.1:8081` | 镜像内 Nginx 转发主控的上游地址 |
| `ZPROXY_IPGEO_DIR` | `/usr/share/zproxy/ipgeo` | 离线 IP 归属地数据目录（容器已内置） |
| `ZPROXY_AGENT_DL_DIR` | `""` | 可选：额外的内置 Agent 发布包扫描目录（优先级低于数据卷 `/var/lib/zproxy/dl/agent`） |
| `ZPROXY_ONLINE_USER_TIMEOUT_SEC` | `90` | 在线用户统计超时时间（秒，可选调优） |
| `ZPROXY_TRAFFIC_INTERVAL_SEC` | `30` | Agent 流量上报周期（秒，可选调优） |
| `GOMEMLIMIT` | 自动计算 | 可选覆盖 Go 运行时软内存上限；未设置时自动按容器 cgroup / 宿主机内存计算（≤512 MB 取 75%、下限 64 MB；>512 MB 取 80%、上限 2 GB） |

### 6.2 被控端 Agent `config.yaml`（`/etc/zproxy-agent/config.yaml`）

| 配置项 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `master_url` | string | **必填** | 主控外部地址（含 `base_path`，如 `https://panel.example.com`） |
| `token` | string | **必填** | 节点认证令牌（明文仅保存在被控端，文件权限 `0600`） |
| `data_dir` | string | `/var/lib/zproxy-agent` | Agent 状态目录（未确认流量、升级状态、Snell 配置等） |
| `snell_server_v5_path` | string | `/usr/local/bin/snell-server-v5` | 显式指定且可执行时优先使用，否则自动释放并使用 Agent 内置的 `snell-server` v5 |
| `snell_server_v6_path` | string | `/usr/local/bin/snell-server-v6` | 显式指定且可执行时优先使用，否则自动释放并使用 Agent 内置的 `snell-server` v6 |
| `snell_extract_dir` | string | `/usr/local/lib/zproxy-agent/snell` | 内置 `snell-server` 启动释放目录（按内容 SHA-256 前 12 位分子目录并自动清理旧版本） |
| `insecure_skip_verify` | bool | `false` | 跳过主控 TLS 证书校验（仅限测试环境自签证书） |
| `access_log_dir` | string | `/var/log/zproxy-agent` | 连接级代理访问日志目录（写入 `access.log`） |
| `drain_timeout_sec` | int | `600` | 平滑升级时旧进程等待已有 TCP 连接排空的最长秒数 |
| `max_global_conns` | int | `16384` | 代理内核全局活跃连接上限（TCP/UDP 分别计数） |
| `max_per_user_conns` | int | `4096` | 单用户活跃连接上限（TCP/UDP 分别计数） |
| `log.level` | string | `info` | 日志级别：`debug` / `info` / `warn` / `error` |
| `log.output` | string | `file` | 输出目标：`file` 或 `stdout` |
| `log.format` | string | `json` | 日志格式：`json` 或 `text` |
| `log.file` | string | `/var/log/zproxy-agent/agent.log` | Agent 运行日志文件路径 |
| `log.max_size_mb` | int | `50` | 单日志文件轮转大小阈值（MB） |
| `log.max_backups` | int | `5` | 保留的历史轮转文件数量 |
| `log.max_age_days` | int | `30` | 历史轮转文件最长保留天数（自动 gzip 压缩） |

---

## 7. 外部代理来源拉取安全说明（EXTSUB）

- **默认关闭**：外部代理来源功能（`portal.ext_sources_enabled`）默认关闭，仅在管理员主动开启后生效。
- **SSRF 防护**：主控拉取用户填写的外部订阅链接时，强制禁止环境变量代理（`Proxy: nil`），仅允许 `http`/`https`，重定向最多 3 跳且逐跳复核；在拨号阶段单次解析 DNS 并按字面 IP 连接（防 DNS Rebinding），强制拒绝回环、RFC1918 私网、链路本地、CGNAT `100.64.0.0/10`、组播、未指定地址、云元数据地址（`169.254.169.254` / `100.100.100.200` / `fd00:ec2::254`）、本机网卡地址及主控自身域名；响应体与 gzip/deflate 解压后均受 `portal_ext_sources_max_bytes` 上限约束（默认 2 MiB，防 zip bomb）。
- **切勿在生产环境设置 `ZPROXY_EXTSUB_TEST_ALLOW_CIDR`**：该环境变量仅用于隔离测试容器网络的端到端测试放行指定测试 CIDR，生产部署严禁配置，以免削弱内网 SSRF 防护。
- **不适用 ZProxy 统计与审计**：用户外部来源的代理节点流量不经过 ZProxy 服务器，因此 ZProxy 的流量计费、访问规则与访问审计均不适用于这些外部节点。
