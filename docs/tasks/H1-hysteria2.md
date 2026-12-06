# 任务单 H1：Hysteria2 正式接入 + nftables 管理器

前置：H0 已验收（`internal/core/hysteria2/`）。契约已定稿：`internal/wire/wire.go`（`Hysteria2Settings`）和 `docs/design/protocol-contract.md`（**先完整读**）。**不得修改 wire.go，不改 web/。**

## 1. Agent
- `internal/core/hysteria2` 按 `wire.Hysteria2Settings` 构造，`core.Register(wire.ProtoHysteria2, ...)`，在 `proto/all` 加导入。`UDP=false` 时拒绝 UDP 会话。
- 凭据：`UserCred.Password`（主控下发的是 users.uuid 字符串）。
- 证书变化时热替换（H0 已实现），其他字段变化重建入站。

## 2. nftables 管理器 `internal/agent/nft`（M6 Snell 也会用，接口要通用）
- 只在 `table inet zproxy` 内操作，**不碰其他表**；Agent 启动时创建 / 接管，规则以「期望状态」整体同步（`nft -f` 原子替换 zproxy 表内的链，或增量，二选一并说明）。
- 本任务需要的能力：**端口跳跃**——`prerouting` 链（nat 类型）把 UDP `port_hop_start-port_hop_end` 重定向到入站端口（IPv4 和 IPv6）。
- 为 M6 预留：按端口计数的 counter 接口（创建 / 读取 / 删除），这次实现并写单元测试，但只在 Snell 里使用。
- 没有 nft 或没有权限时：端口跳跃不可用，在 config.result 里报告该入站的 warning，入站本身照常运行。
- 单元测试：用假的 nft 执行器验证生成的规则文本、同步逻辑、错误处理。

## 3. 主控
- 入站 API 放开 `hysteria2`：校验写在 `internal/master/server/inbound_validate_hysteria2.go`，`inbounds.go` 只加注册行。
  - 证书同 AnyTLS 规则（`tls.X509KeyPair`、未过期；`key_pem` 不返回，编辑不提交则保留，返回 `cert_info`）；
  - `obfs_password` 空或 ≥ 4 字节；`up_mbps` / `down_mbps` ≥ 0；
  - 端口跳跃范围：都为 0 或 1024 ≤ start ≤ end ≤ 65535，且不包含入站自身端口；与同节点其他 **UDP** 占用（其他 Hysteria2 的端口和跳跃范围、开了 UDP 的入站端口等）不冲突。Hysteria2 用 UDP 端口，可以和同端口的 TCP 入站共存。
- `configbuild.mapUserCred` 加 hysteria2 的 case（Password = uuid 字符串）。

## 4. 测试
- 单元测试 -race 通过。
- 测试环境：Agent 容器需要 `NET_ADMIN` 才能操作 nft（只改 `deploy/dev/compose.yml` 的 agent，加 `cap_add: [NET_ADMIN]`，并确认镜像里有 nft，没有就在 dev 镜像里安装）。**不得在宿主机上加任何 nft / iptables 规则**，只在容器的网络命名空间内。
- `scripts/dev/e2e-h1.sh`（测试环境有锁，自动排队；容器名 `zproxy-h1-*`）：
  - 客户端：官方 hysteria 客户端（`tobyxdd/hysteria` 镜像）、sing-box、mihomo，版本写死；
  - 两个用户 TCP 5,000,000 字节，流量比值 1.0–1.05；UDP DNS；Salamander 开和关；
  - 端口跳跃：客户端配置跳跃范围，验证连通，并在 agent 容器里 `nft list table inet zproxy` 能看到规则；删除入站后规则被清理；
  - 重置凭据、停用用户。
  - e2e-m1 到 e2e-m5 全部仍然通过（如果 X1 已经交付了 e2e-x1，也要通过）。

## 5. 交付
按 AGENTS.md §4 格式交付，附：客户端版本与配置片段（密码 `***`）、`nft list table inet zproxy` 输出示例、nft 管理器的接口说明（给 M6 用）。
