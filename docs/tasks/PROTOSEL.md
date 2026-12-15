# PROTOSEL：访问规则「协议嗅探」的匹配模式改为下拉选择

工作树：/Volumes/SSD/项目/ZProxy/.wt/w42（分支 protosel，基于 main 1.0.7）。不要提交 git。只改 web/ 和 scripts/dev/ui-smoke/smoke.mjs。

## 现状
新建或编辑访问规则时，匹配类型选「协议嗅探 (protocol)」后，匹配模式仍然是一个自由文本输入框，提示文字是 `bittorrent / tls / http / quic`。
后端只接受这四个值，见 internal/master/server/v9c_access_rules.go:214，填错会报错。

## 要求
1. 匹配类型为 protocol 时，匹配模式改成单选下拉（弹窗内使用 Portal Select，和现有 select.tsx 一致）。选项如下：
   - `bittorrent` — BitTorrent（P2P 下载，含 uTP / DHT）
   - `tls` — TLS（HTTPS 等加密连接）
   - `http` — HTTP（明文网页）
   - `quic` — QUIC（HTTP/3，UDP）
   每个选项显示中文名和一行简短说明，提交的值是英文小写。
2. 新建时默认选中 bittorrent。从其他类型切换到 protocol 时，如果原来的值不在这四个里，就重置为 bittorrent；从 protocol 切换到其他类型时，清空匹配模式。
3. 编辑已有规则时，正确回显当前值。如果历史数据里的值不在列表中（例如大小写不同），先按小写匹配；仍然匹配不上的，显示为「未知值：xxx」，并要求重新选择后才能保存。
4. 规则列表里 protocol 类规则的匹配模式列，显示中文名，例如「BitTorrent」，鼠标悬停时显示原始值。
5. 检查其他展示协议值的地方，统一使用同一份映射表（放在 web/src/lib 下）：
   - 用户详情里的访问规则卡片 UserAccessRulesCard；
   - 访问记录中「协议：xxx」的展示。
6. 亮色和暗色主题都正常，390px 宽度下可用，下拉不能被弹窗裁切。

## 验收
- `scripts/dev/web.sh run lint`、`scripts/dev/web.sh run build`。
- 前端单测：`bash -c 'source scripts/dev/env.sh; remote "cd \$REMOTE_DIR && docker run --rm -v \\\$PWD:/r -w /r/web \$NODE_IMAGE sh -c \"node --test tests/*.test.mjs\""'`。新工作树要先执行 `scripts/dev/web.sh install`。
- smoke.mjs 增加一条交互测试：新建规则 → 选择协议嗅探 → 下拉选中 quic → 保存 → 列表显示「QUIC」→ 编辑时回显正确。截一张亮色截图。
- `scripts/dev/image.sh w42 e2e-ui && UI_SMOKE_IMAGE=zproxy:w42 scripts/dev/regress.sh ui`

交付：AGENTS.md 格式的报告，附上截图路径。继续当前任务直到完成。
