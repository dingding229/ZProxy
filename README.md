# ZProxy

ZProxy 是一款轻量级多节点代理与端口转发管理面板，采用「主控单镜像 + 被控端 Agent」架构，支持 VLESS（REALITY / XHTTP / 上下行分离）、Shadowsocks-2022、AnyTLS、Hysteria2、Snell v5/v6、SOCKS5、出站分流路由（含 WARP）、端口转发与多客户端订阅分发。

## 特性亮点

- **单镜像部署**：主控容器内置 Nginx、前端静态资源、主控服务与多架构 Agent 发布包，支持只读根文件系统与子路径部署（`ZPROXY_BASE_PATH`）。
- **多架构支持**：主控镜像与 Agent 均原生支持 `linux/amd64` 与 `linux/arm64`，安装脚本自动识别 `systemd`（Debian/Ubuntu/Rocky 等）与 `OpenRC`（Alpine）。
- **安全与可观测**：管理员 TOTP 两步验证、Ed25519 签名 Agent 灰度升级与 5 分钟崩溃自动回滚、日志脱敏、实时 SSE 日志流、在线热备与恢复。

## 快速开始

```bash
mkdir -p /opt/zproxy && cd /opt/zproxy
curl -fsSLO https://raw.githubusercontent.com/dingding229/ZProxy/main/deploy/docker/docker-compose.yml

# 使用 Docker Hub 镜像启动（将 <dockerhub-user> 替换为实际命名空间，或使用指定版本标签）
ZPROXY_IMAGE=<dockerhub-user>/zproxy:latest docker compose up -d

# 查看首次启动生成的默认 admin 密码
docker compose logs zproxy | grep "initialized default admin"
```

## 版本说明

主控（Docker 镜像）与 Agent（被控端二进制）采用**独立版本号**与两条发布线（首个版本均为 `0.0.1`）：
- **主控**：标签 `master-v<semver>` → Docker Hub 镜像标签 `<semver>` / `<主.次>` / `latest`（开发预览为 `edge`）；
- **Agent**：标签 `agent-v<semver>` → GitHub Release 签名二进制包；已部署主控无需更换镜像，可直接从发布源拉取并验签新版本 Agent 后一键灰度升级节点。

## 文档

- [部署与运维手册（DEPLOY.md）](docs/DEPLOY.md) — 从零部署主控、外层反代、TLS 证书、接入节点、日常运维、故障排查与完整配置表
- [发布与升级运维手册（RELEASE.md）](docs/RELEASE.md) — Ed25519 签名密钥管理、GitHub Actions 自动发布、金丝雀升级与回滚
- [外层反向代理示例（scripts/proxy/README.md）](scripts/proxy/README.md) — Nginx、Caddy v2 与 XHTTP 上下行分离配置模板
