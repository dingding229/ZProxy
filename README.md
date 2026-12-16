# ZProxy

ZProxy 是一款轻量级、多服务器代理与端口转发管理面板，采用 **「主控单镜像 + 被控端 Agent」** 架构，面向个人与小团队自建场景，开箱即用、低资源占用、安全可控。

## 核心功能

- **多协议代理入站**：
  - **VLESS**（支持 TCP / WS / gRPC / XHTTP、TLS / REALITY、VLESS Encryption、Fallback 回落与 XHTTP 上下行分离）
  - **Shadowsocks-2022**（`2022-blake3-aes-128/256-gcm` 多用户与 `chacha20-poly1305` 按用户独立端口，可选 ShadowTLS）
  - **AnyTLS**（支持 TLS 与 REALITY，UDP 走 UoT v2）
  - **Hysteria2**（支持 UDP 端口跳跃与速率控制）
  - **Snell v5 / v6**（官方 `snell-server` 已内置于 Agent 二进制，启动时原子释放校验，nftables 端口流量计数，可选 ShadowTLS）
  - **Trojan / VMess / SOCKS5**（含 SOCKS5 单端口复用 UDP 中继与可选歧义回退端口）
- **端口转发与中转**：TCP / UDP 端口转发与多层中转入口管理，连接级统计与限流保护。
- **出站分流与路由**：支持直连、黑洞、SOCKS5 / HTTP / WireGuard / Cloudflare WARP（自动注册）及链式出站，基于域名、IP CIDR、`geosite` / `geoip`、协议嗅探（TLS / HTTP / BitTorrent）的规则分流与一键模板。
- **用户管理、套餐与自助门户**：
  - 套餐模板与多用户套餐实例（按月/按天/一次性周期、双向/单向/取大倍率折算、单用户单入站限速与并发上限、到期与超额自动下线与踢连）；
  - 统一用户批量操作（最多 500 人预览并批量启停、续期、加流量、重置用量、开通/更换套餐与删除）；
  - 可选用户自助门户（独立登录与 TOTP，查看用量、在线设备与订阅链接）；
  - 服务器月流量额度（网卡累计差值防回绕、校准偏移、往期归档、近 7 天日均预测、超额自动暂停入站并重置恢复）。
- **多维度流量明细与探测**：按服务器（含未归属流量）、按用户、按服务器/入站、连接来源 IP（离线 IP 归属地与运营商）、网速峰值、转发流量六维统计；内置服务器主动探测矩阵与延迟曲线。
- **多客户端订阅与服务器防护**：
  - 支持 Clash / Mihomo、Sing-box、Surge、Shadowrocket、V2Ray / URI 等多目标导出与自定义节点命名模板；
  - 统一使用 `/sub/{token}`，支持无效令牌暴力封禁、按 IP 频率限制、订阅泄露检测、内网豁免与「仅限代理客户端 UA」开关；
  - 服务器来源 IP 屏蔽（手动/自动）、按国家/ASN/外部黑名单的 IP 名单屏蔽、访问控制规则（默认严格模式，可选远端 DNS 兼容）、在线 IP 上限、服务器端口防护（nftables 防锁死 120s 确认）及首页伪装服务器状态页。
- **证书与运维可观测**：
  - 集中式 TLS 证书管理（Cloudflare DNS-01 ACME 自动签发续期、自定义上传、自签证书，支持 Reality「偷自己」）；
  - 日志中心（主控持久化日志、主控/服务器/网页运行问题库、后台任务看门狗、一键脱敏诊断包、临时调试日志与操作审计）与面板实时 SSE 日志流；
  - 在线 SQLite 热备（含远程备份）与 512 MiB 恢复、管理员 TOTP 两步验证与会话管理、配置变更历史与事件记录。
- **主控与 Agent 独立发版**：
  - 主控单镜像（内置 Nginx + 前端 + 主控 + 默认内置 Agent），支持 `linux/amd64` / `linux/arm64`、只读根文件系统、子路径部署（`ZPROXY_BASE_PATH`）与自适应 `GOMEMLIMIT` 内存上限（实测 128 MiB / 256 MiB 容器可稳定运行）；
  - Agent 支持 `systemd`、Alpine `OpenRC` 与 OpenWrt `procd`（22.03+，`amd64`/`arm64`）原生一键安装/幂等重装/彻底卸载，主控运行时自动拉取并 Ed25519 验签新版本 Agent，支持金丝雀灰度升级与 5 分钟崩溃自动回滚。

## 快速开始

```bash
mkdir -p /opt/zproxy && cd /opt/zproxy
curl -fsSLO https://raw.githubusercontent.com/dingding229/ZProxy/main/deploy/docker/docker-compose.yml

# 使用 Docker Hub 多架构镜像启动（默认 dingding229/zproxy:latest；镜像版本与各项配置直接在 docker-compose.yml 中修改）
docker compose up -d

# 查看首次启动打印的一次性管理员注册 KEY，随后打开面板完成初始管理员注册
docker logs zproxy

# 若忘记管理员密码，可通过应急命令重置：
# docker exec -u 10001:10001 zproxy zproxy-master reset-admin

# 验证健康检查
curl -fsS http://127.0.0.1:8080/healthz
```

> 默认仅监听 `127.0.0.1:8080`，生产环境请配合外层 Nginx 或 Caddy 终止 HTTPS（参见 `scripts/proxy/`）。首次登录后请立即修改密码、开启 TOTP，并单独离线备份 `/var/lib/zproxy/secret.key`。若启用了自定义后台路径（`admin_path`）后忘记路径，可执行 `docker exec -u 10001:10001 zproxy zproxy-master reset-admin-path` 并重启容器恢复为 `/`。

## 生产环境全新安装

> **安装前说明**：`v1.0.0` 为清理后的唯一首个正式版本，**不兼容旧版本的数据库、备份与 Agent，旧数据不会自动迁移或保留**。已有旧版本生产环境必须全新安装；如需留存旧配置作为重建参考，请先在停服前备份旧数据目录（含 `secret.key`）。

1. **备份旧数据并移除旧主控（不要原地复用旧数据目录/数据卷）**：
   ```bash
   cd /opt/zproxy
   # 如需留存旧数据参考（含 secret.key），先从运行中的旧容器拷贝出来
   docker cp zproxy:/var/lib/zproxy ./zproxy-old-backup
   chmod 600 ./zproxy-old-backup/secret.key

   # 停止并移除旧主控容器及默认数据卷 zproxy_data
   docker compose down -v
   # 若旧部署使用宿主机目录挂载到 /var/lib/zproxy，请执行 docker compose down 并将该目录移走（如 mv ./data ./data.old），不要原地复用
   ```

2. **拉取最新 `docker-compose.yml` 并启动主控**（配置项说明见 [docs/DEPLOY.md](docs/DEPLOY.md) §1.1）：
   ```bash
   curl -fsSLO https://raw.githubusercontent.com/dingding229/ZProxy/main/deploy/docker/docker-compose.yml
   # 按需编辑 docker-compose.yml 中的 ZPROXY_PUBLIC_URL、ZPROXY_TRUSTED_PROXIES 等环境变量
   docker compose pull && docker compose up -d
   ```

3. **获取一次性注册 KEY 并注册初始管理员**（详见 [docs/DEPLOY.md](docs/DEPLOY.md) §1.2）：
   ```bash
   docker logs zproxy | grep setup_key
   ```
   打开面板（默认 `http://127.0.0.1:8080/`），使用日志中的 `setup_key` 注册初始管理员账号与密码；注册完成后该 KEY 立即失效。

4. **安全加固、反代配置与密钥备份**（详见 [docs/DEPLOY.md](docs/DEPLOY.md) §1.3、§1.4、§2.1、§2.2）：
   - 登录后立即在「安全设置 / TOTP」开启两步验证并保存一次性恢复码；
   - 在「系统设置」配置主控公网地址（`master_url`），并按 `scripts/proxy/` 配置外层 Nginx / Caddy 与 HTTPS；
   - 单独离线备份新生成的 `/var/lib/zproxy/secret.key`（不包含在数据库备份中）：
     ```bash
     docker cp zproxy:/var/lib/zproxy/secret.key ./secret.key.bak
     chmod 600 ./secret.key.bak
     ```

5. **各服务器彻底卸载旧 Agent 并重新安装**（详见 [docs/DEPLOY.md](docs/DEPLOY.md) §3.1、§3.4）：
   - 在每台旧服务器执行彻底卸载（清理服务、二进制、配置、数据与日志）：
     ```sh
     curl -fsSL https://panel.example.com/dl/install-agent.sh | sudo sh -s -- uninstall --purge
     ```
   - 在面板 **服务器 → 新建服务器** 创建服务器并复制新的一键安装命令，在服务器上执行：
     ```sh
     curl -fsSL https://panel.example.com/dl/install-agent.sh | sudo sh -s -- --token <NODE_TOKEN>
     ```

6. **重建业务配置**：在面板重新配置证书、入站、转发/路由、套餐与用户。

7. **上线验证**：
   ```bash
   # 1. 验证主控健康检查（预期输出 {"ok":true}）
   curl -fsS http://127.0.0.1:8080/healthz
   ```
   - 在面板 **服务器** 页确认全部服务器状态为「在线」；
   - 在用户详情页复制订阅链接，验证 `curl -fsSI https://panel.example.com/sub/<USER_TOKEN>` 返回 `200` 且客户端可正常拉取与连通。

## 版本说明

主控（Docker 镜像）与 Agent（被控端二进制）采用**独立版本号**与两条发布线（首个正式版本均为 `1.0.0`）：

- **主控**：Git 标签 `master-v<semver>` → Docker Hub 镜像标签 `<semver>` / `<主.次>` / `latest`（`main` 分支开发预览为 `edge`）；
- **Agent**：Git 标签 `agent-v<semver>` → GitHub Release 签名二进制包；已部署主控无需更换镜像，可直接从 GitHub Releases 拉取并验签新版本 Agent 后一键灰度升级服务器。

## 文档导航

- [更新日志（CHANGELOG.md）](CHANGELOG.md) — 各版本变更记录
- [部署与运维手册（docs/DEPLOY.md）](docs/DEPLOY.md) — 从零部署主控、外层反代、TLS 证书、接入服务器、日常运维、故障排查与完整配置项表
- [发布与升级运维手册（docs/RELEASE.md）](docs/RELEASE.md) — Ed25519 签名密钥管理、GitHub Actions 双线发布、金丝雀升级与回滚
- [外层反向代理示例（scripts/proxy/README.md）](scripts/proxy/README.md) — Nginx、Caddy v2 与 XHTTP 上下行分离配置模板
- [接口文档（docs/API.md）](docs/API.md) / [数据库文档（docs/DB.md）](docs/DB.md) — 面向二次开发与运维的 API 与表结构参考
