# 任务单 M1b：管理面板前端（第一版）

> 先读 `AGENTS.md`、`docs/DESIGN.md` §9。M1a 的后端 API 已完成，本任务只做前端，外加主控里与前端相关的一处小改动（§3）。
> 所有 npm 操作只能用 `scripts/dev/web.sh` 在测试服务器上执行，**本地不得运行 npm、vite、tsc**。

## 0. M1a 返工（Claude 审核时发现的问题，先做这部分）

1. `PUT /api/auth/password`：新密码少于 8 位时返回 400，错误码 `weak_password`；补一个单元测试。
2. Hub 的 `states` 内存数据在节点删除后一直残留：
   - 给 Hub 加一个 `Forget(nodeID)` 方法，删除该节点的会话和状态；
   - 删除节点的接口改为调用它，取代原来的 `Kick`；
   - 补单元测试，确认删除后 `Status` 返回 `false`。
3. `internal/agent/sysinfo` 目前没有测试。把解析逻辑抽成接收 `io.Reader` 或字符串的纯函数，并补单元测试，覆盖：
   - `/proc/net/dev` 解析，以及虚拟网卡的过滤；
   - `/proc/stat` 两次采样的 CPU% 计算；
   - `/proc/meminfo` 解析；
   - `os-release` 解析。

   测试数据用内嵌的样本文本，不依赖测试机上真实的 `/proc`。
4. `deploy/dev/compose.yml`：两个服务都改为 `restart: "no"`。测试服务器还跑着别的服务，开发容器不应在服务器重启后自动起来。

## 1. 技术栈（`web/`）

- Vite + React 19 + TypeScript（strict 模式）
- TailwindCSS 4 + shadcn/ui：组件源码直接放进 `web/src/components/ui/`，不要依赖 shadcn CLI 的交互流程
- TanStack Router（代码式路由即可，不需要文件路由插件）、TanStack Query
- react-hook-form + zod、lucide-react（图标）、sonner（提示消息）
- ESLint（typescript-eslint）
- `package.json` 的脚本要包括：`dev`、`build`（先 `tsc -b` 再 `vite build`）、`lint`
- `vite.config.ts` 里设 `base: './'`，产物输出到 `web/dist`

## 2. 页面与功能

所有接口都走 M1a 的 API，请求带 cookie。

1. **登录页**：用户名和密码；收到 401 时提示错误；收到 429 时提示「尝试过于频繁，请稍后再试」。
2. **布局**：左侧导航（概览、节点、审计日志），右上角显示当前用户，可修改密码、退出登录。任何接口返回 401 都跳回登录页。
3. **概览 / 节点列表**（首页）：每 5 秒自动刷新。
   - 每个节点一张卡片，显示：
     - 名称和地址
     - 在线/离线标记
     - CPU%、内存、磁盘的进度条
     - 实时上下行网速
     - 开机时长
     - Agent 版本
     - 配置状态：已应用 / 待应用 / 出错（根据 `revision` 和 `applied_rev` 判断）
   - 离线的节点显示「最后在线：xx 分钟前」。
4. **新建节点**：在对话框里填名称和地址。
   - 提交成功后显示令牌和安装命令，带复制按钮，并醒目提示「令牌只显示这一次」。
5. **节点详情**：
   - 系统信息
   - 最近一次心跳的全部指标
   - 最近一次 `config.result`，包括逐个入站的错误
   - 编辑、停用/启用、重置令牌（需要二次确认，成功后同样显示一次性令牌）、删除（需要输入节点名确认）
6. **审计日志**：表格展示，按时间倒序，用「加载更多」翻页（`before_id`）。
7. **修改密码**：在对话框里填旧密码和新密码（新密码至少 8 位，需输入两次确认）。
8. **主题**：支持亮色/暗色，默认跟随系统，可以手动切换。
9. **布局适配**：手机宽度（375px）下可正常使用，侧栏收起为抽屉。
10. **数字格式**：字节显示为 KiB/MiB/GiB/TiB，网速显示为 /s，时间显示为相对时间加完整时间的悬停提示。

## 3. 主控小改动：base_path

前端要能部署在反代的子路径下（例如 `https://example.com/zproxy/`）。

1. 在 `web/index.html` 的 `<head>` 里放一个占位标签：`<base href="%ZP_BASE%">`。
2. 修改主控的 `spaHandler`：返回 `index.html` 时，把 `%ZP_BASE%` 替换成 `config.BasePath` 加上末尾的 `/`。替换只需在首次请求时做一次，结果缓存在内存里。
3. 前端的 API 请求和路由都基于 `document.baseURI` 计算：
   - API 请求用 `new URL('api/...', document.baseURI)`；
   - TanStack Router 的 `basepath` 取 `new URL(document.baseURI).pathname`。
4. 为这个改动补单元测试，覆盖 `base_path` 为 `/` 和 `/zproxy` 两种情况。

## 4. 构建与联调

1. `scripts/dev/web.sh install`：会自动把 `package.json` 和 `package-lock.json` 拉回本地，这两个文件要纳入版本管理。
2. `scripts/dev/web.sh run lint`、`scripts/dev/web.sh run build`：都必须零错误；`build` 的产物留在服务器的 `web/dist`。
3. 前端构建完成后，再运行 `scripts/dev/build.sh` 和 `scripts/dev/up.sh`，主控就会带上新的前端。
4. 在 `scripts/dev/e2e-m1.sh` 末尾追加以下检查：
   - `GET /` 返回 HTML，并且其中包含正确的 `<base href="/">`；
   - 请求任意一个前端路由（例如 `/nodes/1`），同样返回 `index.html`；
   - 请求静态资源（`assets/*.js`）返回 200。

## 验收标准（Claude 会逐条核对）

- `scripts/dev/web.sh run lint` 和 `scripts/dev/web.sh run build` 都通过
- `scripts/dev/go.sh vet ./...`、`CGO_ENABLED=1 scripts/dev/go.sh test -race ./...` 都通过
- `scripts/dev/e2e-m1.sh` 输出 PASS
- Claude 会通过 SSH 隧道在浏览器里实际操作一遍：登录 → 新建节点 → 看到节点在线和各项指标 → 重置令牌 → 查看审计日志 → 修改密码 → 退出登录；桌面宽度和手机宽度各走一遍
- 依赖只能是 §1 中列出的库，以及它们必需的 peer 依赖；如果要额外增加，在报告里说明理由
- 结束时按 `AGENTS.md` §4 的格式交付报告
