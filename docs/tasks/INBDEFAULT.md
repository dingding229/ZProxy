# INBDEFAULT：新建入站默认开启「访问日志」和「IPv6 监听」

工作区：/Volumes/SSD/项目/ZProxy/.wt/w52（分支 inbdefault，基于 main 40e89e0）。首次先 `scripts/dev/web.sh install`。

## 要求
1. 新建入站表单默认值（`web/src/components/inbounds/types.ts`）：`accessLog: true`、`snell.ipv6: true`。「开启访问日志」说明文字去掉「默认关闭」，改为「默认开启；在节点本地记录……」。
2. 只影响新建。编辑已有入站时必须显示库里的实际值（`s.ipv6 === true`、access_log），不得因默认值变化把已有入站改为开启，也不做数据迁移。
3. 切换协议、模板、复制入站、从节点详情新建等所有新建入口默认值一致；用户手动关闭后切换协议再切回，不要被悄悄打开。
4. 创建 API 缺省字段的行为不变（不传仍为 false），避免影响脚本调用。
5. 验证 IPv6 默认开启在纯 IPv4 节点上是否安全。snell 配置里 `ipv6 = true` 会同时影响监听（`listen = [::]:port`）和服务端出站解析，需在测试服务器上用 zproxy- 前缀的容器实测 snell v5、v6：
   - a. 容器无公网 IPv6（有协议栈、无 IPv6 路由）：IPv4 客户端能连；访问同时有 A/AAAA 记录的域名仍能成功，且无明显延迟。
   - b. 容器内核关闭 IPv6（`--sysctl net.ipv6.conf.all.disable_ipv6=1`）：进程能否启动、IPv4 客户端能否连。
   - 如果 a 或 b 失败，不要直接默认开启了事：在报告里写明现象，并按以下方式处理——新建时若所选节点已上报本机地址且其中没有公网 IPv6，则该开关默认关闭，并提示「该节点没有 IPv6」；有 IPv6 或尚未上报时默认开启。用户手动改过开关后，切换节点不覆盖。
   - 如果都通过，则一律默认开启。
   - 不改 Agent 代码。
6. 测试：前端单测（新建默认值、编辑已有关闭的入站保持关闭、手动关闭后切换协议不复原）；UI 冒烟断言新建 Snell 入站两个开关默认开启。
7. CHANGELOG `## [Unreleased]` 下「### 改进」加一条，注明只对新建入站生效。不写版本号，不改 package.json。

## 验收（都在测试服务器上通过脚本执行）
- `web.sh run lint`、`run build`、`node --test tests/*.test.mjs`，构建 e2e-ui 镜像后 `regress.sh ui` 通过
- 第 5 条实测的命令与输出摘要贴进报告（PSK 打码）
- 新建 Snell 入站弹窗亮色截图一张，报告给出路径

不要提交 git。其他会话同时在 w46–w51 工作，只动 w52。按 AGENTS.md 格式交付报告。
