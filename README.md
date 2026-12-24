# ZProxy

多服务器代理与端口转发管理面板：一个主控镜像，加上每台服务器一个 Agent。本仓库提供安装方法和 Agent 发布包。

## 安装主控

需要 Docker 与 Docker Compose，支持 `linux/amd64` 和 `linux/arm64`。

```bash
mkdir -p /opt/zproxy && cd /opt/zproxy
curl -fsSLO https://raw.githubusercontent.com/dingding229/ZProxy/main/deploy/docker/docker-compose.yml
docker compose up -d
```

1. 面板默认只监听 `127.0.0.1:8080`，请用 Nginx 或 Caddy 提供 HTTPS，配置示例见 [scripts/proxy](scripts/proxy/README.md)。
2. 打开面板，填写授权码并设置管理员账号。授权码只在主控填一次，各服务器不用填。
3. 授权状态和到期时间在「系统设置 → 授权」查看。
4. 在「系统设置」填写面板的公网地址。
5. 单独备份 `secret.key`，数据库备份里不包含它：

```bash
docker cp zproxy:/var/lib/zproxy/secret.key ./secret.key.bak
```

## 添加服务器

在面板「服务器 → 新建服务器」复制安装命令，到服务器上执行。支持 systemd、Alpine OpenRC 和 OpenWrt 22.03+。

## 升级

先备份，再升级主控，最后在面板里分批升级 Agent：

```bash
cd /opt/zproxy && docker compose pull && docker compose up -d
```

从 1.1.0 及更早版本升级前请先准备好授权码：升级后登录后台会直接看到授权页，填写后主控自动启动。填写之前后台、用户中心和订阅都打不开，各服务器按原配置继续转发。

## 更多说明

完整的部署、备份恢复、故障排查和配置项见 [docs/DEPLOY.md](docs/DEPLOY.md)，版本变化见 [CHANGELOG.md](CHANGELOG.md)。
