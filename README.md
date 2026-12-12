# ZProxy

ZProxy 是一款轻量级、多节点代理与端口转发管理面板，采用 **「主控单镜像 + 被控端 Agent」** 架构，面向个人与小团队自建场景，开箱即用、低资源占用、安全可控。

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
- **多维度流量明细与探测**：按服务器（含未归属流量）、按用户、按节点/入站、连接来源 IP（离线 IP 归属地与运营商）、网速峰值、转发流量六维统计；内置节点主动探测矩阵与延迟曲线。
- **多客户端订阅与节点防护**：
  - 支持 Clash / Mihomo、Sing-box、Surge、Shadowrocket、V2Ray / URI 等多目标导出与自定义节点命名模板；
  - 统一使用 `/sub/{token}`，支持无效令牌暴力封禁、按 IP 频率限制、订阅泄露检测、内网豁免与「仅限代理客户端 UA」开关；
  - 节点来源 IP 屏蔽（手动/自动）、按国家/ASN/外部黑名单的 IP 名单屏蔽、访问控制规则（默认严格模式，可选远端 DNS 兼容）、在线 IP 上限、节点端口防护（nftables 防锁死 120s 确认）及首页伪装服务器状态页。
- **证书与运维可观测**：
  - 集中式 TLS 证书管理（Cloudflare DNS-01 ACME 自动签发续期、自定义上传、自签证书，支持 Reality「偷自己」）；
  - 日志中心（主控持久化日志、主控/节点/网页运行问题库、后台任务看门狗、一键脱敏诊断包、临时调试日志与操作审计）与面板实时 SSE 日志流；
  - 在线 SQLite 热备（含远程备份）与 512 MiB 恢复、管理员 TOTP 两步验证与会话管理、配置变更历史与事件记录。
- **主控与 Agent 独立发版**：
  - 主控单镜像（内置 Nginx + 前端 + 主控 + 默认内置 Agent），支持 `linux/amd64` / `linux/arm64`、只读根文件系统、子路径部署（`ZPROXY_BASE_PATH`）与自适应 `GOMEMLIMIT` 内存上限（实测 128 MiB / 256 MiB 容器可稳定运行）；
  - Agent 支持 `systemd` 与 Alpine `OpenRC` 一键安装/幂等重装/彻底卸载，主控运行时自动拉取并 Ed25519 验签新版本 Agent，支持金丝雀灰度升级与 5 分钟崩溃自动回滚。

## 快速开始

```bash
mkdir -p /opt/zproxy && cd /opt/zproxy
curl -fsSLO https://raw.githubusercontent.com/dingding229/ZProxy/main/deploy/docker/docker-compose.yml

# 使用 Docker Hub 多架构镜像启动（默认 dingding229/zproxy:latest；镜像版本与各项配置直接在 docker-compose.yml 中修改）
docker compose up -d

# 查看首次启动自动生成的 admin 一次性初始密码（仅 root 可读，首次登录或改密后自动删除）
docker exec zproxy cat /var/lib/zproxy/initial-admin-password

# 若忘记密码或已有安装需重置管理员密码：
# docker exec -u 10001:10001 zproxy zproxy-master reset-admin

# 验证健康检查
curl -fsS http://127.0.0.1:8080/healthz
```

> 默认仅监听 `127.0.0.1:8080`，生产环境请配合外层 Nginx 或 Caddy 终止 HTTPS（参见 `scripts/proxy/`）。首次登录后请立即修改密码、开启 TOTP，并单独离线备份 `/var/lib/zproxy/secret.key`。若启用了自定义后台路径（`admin_path`）后忘记路径，可执行 `docker exec -u 10001:10001 zproxy zproxy-master reset-admin-path` 并重启容器恢复为 `/`。

## 版本说明

主控（Docker 镜像）与 Agent（被控端二进制）采用**独立版本号**与两条发布线（首个版本均为 `0.0.1`）：

- **主控**：Git 标签 `master-v<semver>` → Docker Hub 镜像标签 `<semver>` / `<主.次>` / `latest`（`main` 分支开发预览为 `edge`）；
- **Agent**：Git 标签 `agent-v<semver>` → GitHub Release 签名二进制包；已部署主控无需更换镜像，可直接从 GitHub Releases 拉取并验签新版本 Agent 后一键灰度升级节点。

## 文档导航

- [更新日志（CHANGELOG.md）](CHANGELOG.md) — 各版本变更记录
- [部署与运维手册（docs/DEPLOY.md）](docs/DEPLOY.md) — 从零部署主控、外层反代、TLS 证书、接入节点、日常运维、故障排查与完整配置项表
- [发布与升级运维手册（docs/RELEASE.md）](docs/RELEASE.md) — Ed25519 签名密钥管理、GitHub Actions 双线发布、金丝雀升级与回滚
- [外层反向代理示例（scripts/proxy/README.md）](scripts/proxy/README.md) — Nginx、Caddy v2 与 XHTTP 上下行分离配置模板
- [接口文档（docs/API.md）](docs/API.md) / [数据库文档（docs/DB.md）](docs/DB.md) — 面向二次开发与运维的 API 与表结构参考
