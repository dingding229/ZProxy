# 第三方二进制与运行库声明（Third-Party Notices）

当使用 `-tags snell_bundled` 构建 ZProxy Agent（`linux/amd64`、`linux/arm64`）时，构建脚本 `scripts/fetch-snell.sh` 会从官方源下载并校验 SHA-256 后嵌入以下第三方运行时组件：

## 1. GNU C Library（glibc）与 GCC 运行库（Debian 12 bookworm）

为使官方 `snell-server`（依赖 glibc）能够在基于 musl libc 的 OpenWrt 节点上运行，Agent 仅嵌入了 7 个最小共享库（`ld-linux-x86-64.so.2` / `ld-linux-aarch64.so.1`、`libc.so.6`、`libm.so.6`、`libdl.so.2`、`libpthread.so.0`、`libgcc_s.so.1`、`libstdc++.so.6`，压缩后约 2 MiB），且仅在 OpenWrt 节点上按需释放至 `/usr/local/lib/zproxy-agent/glibc/` 并通过 `ld-linux --library-path` 隔离加载，不修改系统 `/lib`。

| 包名 | Debian 版本 | 架构 | 许可证 | 对应源码获取 |
|---|---|---|---|---|
| `libc6` | `2.36-9+deb12u15` | `amd64` / `arm64` | GNU LGPL-2.1+ | Debian 官方源码归档：`https://security.debian.org/debian-security/pool/updates/main/g/glibc/`（源码包 `glibc_2.36-9+deb12u15.dsc`）及 `https://snapshot.debian.org/package/glibc/2.36-9%2Bdeb12u15/` |
| `libgcc-s1` | `12.2.0-14+deb12u1` | `amd64` / `arm64` | GNU GPL-3.0+ with GCC Runtime Library Exception 3.1 | Debian 官方源码归档：`https://deb.debian.org/debian/pool/main/g/gcc-12/`（源码包 `gcc-12_12.2.0-14+deb12u1.dsc`）及 `https://snapshot.debian.org/package/gcc-12/12.2.0-14%2Bdeb12u1/` |
| `libstdc++6` | `12.2.0-14+deb12u1` | `amd64` / `arm64` | GNU GPL-3.0+ with GCC Runtime Library Exception 3.1 | 同上（`gcc-12_12.2.0-14+deb12u1.dsc`） |

所有二进制包均未做任何源码修改，SHA-256 校验值固定记录在 `scripts/fetch-snell.sh`。根据 LGPL-2.1 条款，用户可按需替换 `/usr/local/lib/zproxy-agent/glibc/` 中的对应共享库或从上述 Debian 源码归档重新构建。

## 2. Snell Server

- 来源：Surge 官方发布（`https://dl.nssurge.com/snell/`），版本 `v5.0.1` 与 `v6.0.0`（`linux-amd64` / `linux-aarch64`），SHA-256 校验值固定记录在 `scripts/fetch-snell.sh`。
- 许可：闭源免费软件，仅用于自建部署场景。

## 3. 构建期工具（不随运行镜像分发）

- **UPX**（`v5.3.1`，GNU GPL-2.0+ with UPX special exception）：仅在 `deploy/docker/Dockerfile` 源码构建阶段（当基础镜像源无 `upx-ucl`/`upx` 包时）从官方 GitHub Release（`https://github.com/upx/upx/releases/tag/v5.3.1`）下载并校验 SHA-256，用于解压官方 `snell-server` 二进制以兼容 OpenWrt `ld-linux` 加载，不包含在最终运行镜像或发布的 Agent 二进制中。
