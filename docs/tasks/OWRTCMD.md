# OWRTCMD：安装命令增加 OpenWrt 方式

工作区：/Volumes/SSD/项目/ZProxy/.wt/w53（分支 owrtcmd，基于 main 40e89e0）。首次先 `scripts/dev/web.sh install`。

## 问题
安装脚本已支持 OpenWrt（procd），但面板（新建节点弹窗、重置令牌、节点详情安装卡片）只给 `curl …` 命令。OpenWrt 默认没有 curl 和 openssl，用户复制后跑不了，界面上也没有任何 OpenWrt 说明（卡片描述只写了 systemd 与 OpenRC）。

## 要求
1. 后端 `nodes_ops.go`：返回 OpenWrt 用的 `install_command_openwrt`、`install_command_openwrt_insecure`、`uninstall_command_openwrt`，创建节点、重置令牌、节点详情三处一致。形式：
   - `wget -q -O - '<url>' | sh -s -- --token '<token>'`；insecure 版加 `--no-check-certificate` 和 `--insecure`；卸载同理。
   - 转义沿用 shellSingleQuote。核对 OpenWrt 自带 uclient-fetch（wget）支持这些参数。
2. 安装脚本 `install-agent.sh.tmpl`（仅 procd 分支）：缺少 openssl 时自动安装 `openssl-util`，让上面一条命令就能装完，不需要用户先手动装依赖。
   - 同时支持 `opkg`（22.03–24.10）和 `apk`（25.12 起 OpenWrt 改用 apk）；ca-bundle、nftables 的现有安装与提示也一并兼容 apk。`apk` 分支只能在识别为 OpenWrt 时走，不影响 Alpine。
   - 使用 `--skip-sig-verify` 时不装 openssl。安装失败时给出手动命令并退出，绝不能自动跳过签名校验。
3. 前端 `NodeInstallCard.tsx`：安装命令上方加系统切换（SegmentedControl）：「Linux（systemd / Alpine）」「OpenWrt」。
   - 选 OpenWrt 时，安装命令和卸载命令都换成对应版本；自签证书开关、令牌打码、复制、无令牌占位、前端兜底生成的命令在两种模式下都正确。
   - OpenWrt 下方一行小字：「需 OpenWrt 22.03 及以上，x86_64 或 arm64；缺少的依赖会自动安装」。
   - 卡片描述补上 OpenWrt。节点已上报系统为 OpenWrt 时默认选中 OpenWrt，否则默认 Linux。
   - 390px 无溢出，亮/暗色正常。
4. 测试：
   - Go 单测：三个字段的内容与转义；模板渲染后 `sh -n` 语法检查；opkg/apk/都没有三种情况（可用桩命令）。
   - `e2e-owrt1.sh`：改为在没有 curl、没有 openssl 的 OpenWrt 容器里，直接执行接口返回的 `install_command_openwrt` 完成安装并上线，再用返回的卸载命令卸载。能取得 25.12（apk）的官方 rootfs 镜像时加测一遍；取不到就在报告说明。
   - 前端单测：两种模式的命令切换。UI 冒烟断言切换后命令以 wget 开头。
5. DEPLOY.md 3.2.1、API.md 同步；CHANGELOG `## [Unreleased]` 下「### 修复」加一条。不写版本号，不改 package.json。

## 验收（都在测试服务器上通过脚本执行）
- `go.sh vet/build`、相关包 `-race` 测试、`web.sh run lint`、`run build`、`node --test tests/*.test.mjs`
- 构建 e2e-ui 镜像后 `regress.sh owrt1 ui` 通过
- OpenWrt 选中状态的弹窗截图：亮色、390px 各一张（令牌打码），报告给出路径

不要提交 git；不改 Agent 代码和 wire/core。另一个会话在 w46 改 CreateNodeDialog / NodeDetailPage（上线后自动关闭弹窗），这两个文件尽量少动。只动 w53。按 AGENTS.md 格式交付报告。
