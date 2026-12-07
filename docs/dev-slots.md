# ZProxy 测试环境多槽位指南（D1）

测试服务器提供 **3 个相互隔离的联调槽位（槽位 `0`、`1`、`2`）**，多个并行开发会话可同时运行各自的 `e2e-*.sh`，无需全部挤在同一把锁上排队。

## 1. 设计原则与兼容性

- **槽位 0 与历史环境完全一致**：容器名 `zproxy-dev-*`、网络 `zproxy-dev`、端口 `18080/18081/18100-18109`、数据目录 `.devdata/`、锁文件 `.devdata/env.lock`。
- **渐进式迁移**：
  - **已迁移脚本**（在 `source env.sh` 前声明 `ZPROXY_SLOT_AWARE=1`）：自动按 **`1 → 2 → 0`** 顺序抢占第一个空闲槽位，优先把槽位 0 留给未迁移脚本。
  - **未迁移脚本**（未设置 `ZPROXY_SLOT_AWARE`）：只使用槽位 `0`，行为与改造前完全一致。
  - **强制指定槽位**：任意脚本均可通过 `ZPROXY_SLOT=1 scripts/dev/e2e-m1.sh` 锁定指定槽位运行。
- **独立构建锁**：`scripts/dev/build.sh`、`scripts/dev/image.sh` 及 `up.sh` 中的 `zproxy-dev-agent:local` 镜像构建共用 `.devdata/build.lock` 串行化，并用临时文件 + 原子 `mv` 替换 `bin/` 二进制，避免多槽位并发构建互相干扰。
- **断线自动释放**：锁由常驻 SSH 连接上的文件描述符持有；脚本正常退出或被 `kill -9` 后，SSH 连接断开，内核立即释放 `flock`，不会留下死锁。

## 2. 槽位资源与端口表

以下端口均已在测试服务器上通过 `ss -tulnp` 确认空闲（仅监听 `127.0.0.1`）：

| 槽位 (`ZPROXY_SLOT`) | Compose 项目 / 网络 (`DEV_NET`) | 容器名 (`DEV_MASTER` 等) | 数据目录 (`DEVDATA`) | 锁文件 | Master 端口 (`MASTER_PORT`) | Web 端口 (`WEB_PORT`) | Agent 端口段 (`AGENT_PORT_BASE`–`END`) | D2 单镜像端口 (`ROOT`/`SUB`) | 额外容器后缀 (`SLOT_SUFFIX`) |
|---|---|---|---|---|---|---|---|---|---|
| `0` | `zproxy-dev` | `zproxy-dev-{master,web,agent,agent2,slow-upstream}` | `.devdata` | `.devdata/env.lock` | `18080` | `18081` | `18100–18109` | `18280 / 18281` | `""`（空） |
| `1` | `zproxy-dev1` | `zproxy-dev1-{master,web,agent,agent2,slow-upstream}` | `.devdata/slot1` | `.devdata/slot1/env.lock` | `19080` | `19081` | `19100–19109` | `19280 / 19281` | `"-s1"` |
| `2` | `zproxy-dev2` | `zproxy-dev2-{master,web,agent,agent2,slow-upstream}` | `.devdata/slot2` | `.devdata/slot2/env.lock` | `20080` | `20081` | `20100–20109` | `20280 / 20281` | `"-s2"` |

> 共享缓存目录：`.devdata/ipgeo-cache`（只读复用）与 `bin/`（原子替换）跨槽位共享；各槽位自己的数据库、配置、`cookies.txt`、`ipgeo/` 均隔离在各自的 `$DEVDATA` 下。

## 3. 常用命令

```bash
# 查看所有槽位的实时状态（FREE/BUSY、已运行时长、持有者、运行中容器）
scripts/dev/slots.sh

# 运行已迁移的 e2e（自动分配空闲槽位，优先 1 → 2 → 0）
scripts/dev/e2e-m1.sh

# 强制在指定槽位运行 e2e
ZPROXY_SLOT=1 scripts/dev/e2e-m1.sh
ZPROXY_SLOT=2 scripts/dev/e2e-m3.sh

# 持有指定槽位锁执行手动维护命令
ZPROXY_SLOT=1 scripts/dev/envlock.sh scripts/dev/up.sh zproxy-dev-master
ZPROXY_SLOT=1 scripts/dev/envlock.sh scripts/dev/down.sh
```

## 4. `env.sh` 导出的槽位变量

脚本 `source "$(dirname "$0")/env.sh"` 后可直接使用以下环境变量：

| 变量 | 槽位 0 | 槽位 1 | 说明 |
|---|---|---|---|
| `ZPROXY_SLOT` | `0` | `1` | 当前槽位编号 |
| `SLOT_SUFFIX` | `""` | `"-s1"` | 拼在额外容器/网络名末尾，防止同脚本跨槽位撞名 |
| `DEV_PROJECT` | `zproxy-dev` | `zproxy-dev1` | `docker compose -p` 项目名 |
| `DEV_NET` | `zproxy-dev` | `zproxy-dev1` | Docker 网络名 |
| `DEV_MASTER` | `zproxy-dev-master` | `zproxy-dev1-master` | 主控容器名 |
| `DEV_WEB` | `zproxy-dev-web` | `zproxy-dev1-web` | 前端 nginx 容器名 |
| `DEV_AGENT` | `zproxy-dev-agent` | `zproxy-dev1-agent` | Agent 容器名 |
| `DEV_AGENT2` | `zproxy-dev-agent2` | `zproxy-dev1-agent2` | 第二个 Agent 容器名（relay profile） |
| `DEV_SLOW_UPSTREAM` | `zproxy-dev-slow-upstream` | `zproxy-dev1-slow-upstream` | 慢速上游容器名（test profile） |
| `DEVDATA` | `.devdata` | `.devdata/slot1` | 远端数据目录（相对项目根） |
| `MASTER_PORT` | `18080` | `19080` | 宿主机主控 API 端口 |
| `WEB_PORT` | `18081` | `19081` | 宿主机前端端口 |
| `AGENT_PORT_BASE` | `18100` | `19100` | 宿主机 Agent 映射起始端口 |
| `AGENT_PORT_END` | `18109` | `19109` | 宿主机 Agent 映射结束端口 |
| `BASE_URL` | `http://127.0.0.1:18080` | `http://127.0.0.1:19080` | 主控 API 根地址 |

## 5. 脚本迁移状态

- **已全部迁移（30/30 个）**：`a1`、`d2`、`e2`、`e3`、`e4`、`f1`、`f1b`、`f2`、`f3`、`f4`、`h1`、`m1`、`m2`、`m3`、`m4`、`m4b`、`m5`、`m6`、`m7`、`m8`、`p1`、`pk1`、`pk3`、`rel2`、`sec1`、`sq1`、`td1`、`ui`、`x1`、`x2`
- **待迁移**：无（0 个）

## 6. 未迁移脚本的 5 分钟迁移指南

当你的会话下一次改动 `e2e-x1.sh` / `e2e-x2.sh` / `e2e-m6.sh` / `e2e-m7.sh` / `e2e-m8.sh` / `e2e-e2.sh` / `e2e-f2.sh` 时，按以下 6 步即可接入多槽位：

1. **声明支持槽位**：在脚本顶部的 `source "$(dirname "$0")/env.sh"` **之前**加一行：
   ```bash
   ZPROXY_SLOT_AWARE=1
   source "$(dirname "$0")/env.sh"
   ```
2. **替换主控地址**：把 `BASE_URL="http://127.0.0.1:18080"` 改为 `BASE_URL="http://127.0.0.1:${MASTER_PORT}"`（或直接复用 `env.sh` 导出的 `$BASE_URL`）。
3. **替换核心容器名与网络名**：
   - `zproxy-dev-master` → `$DEV_MASTER`
   - `zproxy-dev-agent` → `$DEV_AGENT`（`zproxy-dev-agent2` → `$DEV_AGENT2`，`zproxy-dev-web` → `$DEV_WEB`，`zproxy-dev-slow-upstream` → `$DEV_SLOW_UPSTREAM`）
   - `--network zproxy-dev` → `--network $DEV_NET`
   - 启动慢速上游或第二个 Agent 时，直接调用 `"$(dirname "$0")/up.sh" zproxy-dev-slow-upstream`（`up.sh` 会自动补齐 `--profile` 和槽位环境变量），不要手写 `docker compose -p zproxy-dev ...`。
4. **替换数据目录**：把 `.devdata/` 全部改为 `$DEVDATA/`（保留 `.devdata/ipgeo-cache` 和 `.devdata/build.lock` 不变）。
5. **给脚本自建容器/网络加 `${SLOT_SUFFIX}`**：
   - 例如 `zproxy-x2-nginx` → `zproxy-x2-nginx${SLOT_SUFFIX}`，`zproxy-m6-snell` → `zproxy-m6-snell${SLOT_SUFFIX}`。
   - **注意**：如果脚本里有 `<<'REMOTE_EOF'`（单引号 heredoc），需要把 `DEVDATA`、`DEV_NET`、`DEV_AGENT`、`SLOT_SUFFIX` 等作为环境变量显式传给远端 `bash -s`，并避免在 heredoc 内用单引号包裹 `$VAR`。
6. **宿主机映射端口加槽位偏移**：
   - 仅在 `$DEV_NET` 容器网络内部互通的端口（如 `zproxy-dev-agent:18105`）天然按网络隔离，无需改动；
   - 若脚本通过宿主机 `127.0.0.1:<port>` 访问（如 `-p 127.0.0.1:18100:18100` 或 `127.0.0.1:18280`），改用 `$AGENT_PORT_BASE` 或 `$((原端口 + ZPROXY_SLOT * 1000))`。
7. **验证**：执行 `ZPROXY_SLOT=1 scripts/dev/e2e-<name>.sh` 通过即可。

## 7. 多槽位并发回归执行器（`scripts/dev/regress.sh`）

验收或批量回归时，无需手动逐个运行脚本，可直接使用 `scripts/dev/regress.sh` 按 3 槽位并发调度：

```bash
# 查看将要执行的全部 e2e 及槽位模式（slot-aware / slot-0-only）
scripts/dev/regress.sh --list

# 跑全部 scripts/dev/e2e-*.sh
scripts/dev/regress.sh

# 只跑指定的若干个 e2e（支持简写 m1 或全名 e2e-m1.sh）
scripts/dev/regress.sh m1 m2 m3 f4
```

### 调度与输出说明
- **并发策略**：总并发数不超过 **3**；已迁移（`ZPROXY_SLOT_AWARE=1`）脚本最多 3 个并发，各自通过 `env.sh` 抢占空闲槽位；未迁移脚本串行排队占用槽位 `0`。
- **日志与汇总**：
  - 每个脚本的完整输出保存至本地 `.devdata/regress/<YYYYMMDD-HHMMSS>/<name>.log`；
  - 控制台只输出启动/结束状态与最终汇总表（名字、槽位、PASS/FAIL、耗时、备注）；
  - 备注列自动提取脚本输出中最后一行以 `NOTE:` 开头的内容（例如 `e2e-m5.sh` 的 `NOTE: rss=...`）；
  - 存在失败项时，末尾会打印每个失败脚本的日志路径和最后 30 行，并以退出码 `1` 退出；全部通过退出码为 `0`。
- **中断清理**：按 `Ctrl-C` 或向主进程发 `SIGTERM` 时，`regress.sh` 会向所有活跃子进程组发送终止信号，触发 D1 看门狗在 0.5–2 秒内释放远端槽位锁。

## 8. 长时间稳定性测试（`scripts/dev/soak.sh`）

`scripts/dev/soak.sh` 不使用 `e2e-` 前缀，不会被 `regress.sh` 默认全量带上；默认占用槽位 `2`（在 `slots.sh` 中显示为 `soak.sh-...`）：

```bash
# 默认在槽位 2 跑 2 小时，每 60 秒采样一次
scripts/dev/soak.sh --duration 2h --interval 60s
```

压测全部在槽位内部 Docker 网络进行（无外网大流量），覆盖 Socks5 / SS2022 / VLESS+REALITY / AnyTLS / Hysteria2 / Trojan+TLS + TCP 转发 + E2 分流、每 10 分钟配置变更热更新、每 30 分钟主控重启自动重连，采样写入 `.devdata/soak/<时间戳>/samples.csv` 并在结束时自动输出去预热线性拟合结果。


