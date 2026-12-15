# SUBORDER：门户订阅节点统一拖拽排序（ZProxy 节点和外部节点混排）

工作树：/Volumes/SSD/项目/ZProxy/.wt/w43（分支 suborder，基于 main 1.0.7）。不要提交 git。前端和后端都由你负责。

## 用户需求
用户在门户里看到一个合并后的节点列表，包含自己套餐里的 ZProxy 节点和已启用的外部节点，可以拖拽任意交叉排序，订阅按这个顺序输出。

## 设计要求
1. **稳定的节点键**
   - ZProxy 节点：用订阅构建时已有的稳定身份，例如入站 id 加上直连或中转入口 id，具体看 subscription/build.go。不能用显示名称，因为名称模板改了键会变。
   - 外部节点：来源 id 加上 C21 里已经实现的连接配置指纹。来源刷新后，同一个节点的键保持不变。
   - 信息节点（流量、到期）不参与排序，始终放在最前面，保持现有行为。
2. **存储**
   - 新迁移 `00010_user_sub_order.sql`，表 `user_sub_order(user_id FK 级联删除, item_key TEXT, position INTEGER, PRIMARY KEY(user_id,item_key))`。
   - SQL 放在 store/sub_order.go。
   - 数据库恢复和清理用户时同步处理，参考 ext_sources 的做法。
3. **输出规则**
   - 用户保存过排序时：有记录的节点按 position 排；没有记录的新节点按原有默认顺序追加到末尾。ZProxy 新节点和外部新节点的相对位置，沿用 `ext_merge_position`（之前或之后）。
   - 没保存过排序时：输出和现在完全一样。
   - 已经不存在的键：读取时忽略，保存时清理。
   - 排序在名称去重之前还是之后，要保证重名后缀稳定，并在报告里说明。
   - 所有 target 的节点列表都要生效，包括 Clash 系的 proxies 和各代理组内的顺序、sing-box、Surge 等。
   - 按客户端能力过滤之后，剩下的节点相对顺序不变。
   - 订阅请求不能因为排序多做外部拉取，只读缓存。
4. **门户 API**（使用 withPortalAuth，按 user_id 隔离）
   - `GET /api/portal/sub-order` 返回 `{items:[{key, source:"zproxy"|"external", source_name, name, type, server_host?}], customized:bool}`，已经按当前生效顺序排好。不返回凭据。
   - `PUT /api/portal/sub-order`，请求体 `{keys:[...]}`。只接受当前用户实际拥有的键，未知键返回 400；数量受合理上限约束。
   - `DELETE /api/portal/sub-order`：恢复默认顺序。
   - 外部订阅功能没开、但用户有 ZProxy 节点时，排序也可以用，列表里只有 ZProxy 节点。
4.1 管理员在用户详情里能看到「已自定义节点顺序」的标识，只读即可，不做也可以，在报告里说明。
5. **门户 UI**
   - 在「订阅」页或「外部订阅」页加一个「节点排序」入口。推荐放在订阅页，做成卡片加按钮，点开后是全屏或大尺寸弹窗。
   - 列表每行显示：拖拽手柄、序号、节点名、来源标签（ZProxy / 外部·来源名）、协议。
   - 支持拖拽。移动端提供上移、下移按钮，也可以长按拖拽。
   - 提供：搜索过滤（过滤时禁用拖拽）、「置顶」「置底」快捷操作、「恢复默认」、「保存」，未保存就关闭时确认放弃。
   - 外部订阅页「外部节点输出位置」处加一句说明：自定义排序后以排序为准，新节点按此位置追加。
   - 风格和现有门户一致，亮色和暗色都要支持，390px 可用，节点数 500 以上时要流畅（虚拟列表或按需渲染）。

## 测试与验收
- **Go 单测**：
  - 排序应用：混排、新节点追加、删除键、能力过滤后顺序、Clash 组内顺序、重名稳定；
  - API 隔离：A 不能提交 B 的键；
  - 迁移：升级到 00010，以及数据往返。
- **e2e**：扩展 e2e-extsub1.sh，或新建 e2e-suborder1.sh。添加外部节点 → 保存一个交叉顺序 → 检查 uri、clash、singbox 的输出顺序 → 外部来源刷新后顺序保持 → 恢复默认。
- **UI 冒烟**：smoke.mjs 新增交互测试：打开排序 → 拖拽或用按钮调整 → 保存 → 重新打开顺序正确 → 恢复默认。截取亮色截图：排序弹窗、移动端。
- **命令**：
  - `scripts/dev/go.sh vet ./...`
  - `CGO_ENABLED=1 scripts/dev/go.sh test -race ./internal/master/...`
  - web 的 lint、build 和前端单测；新工作树先执行 `scripts/dev/web.sh install`
  - `scripts/dev/image.sh w43 e2e-ui && UI_SMOKE_IMAGE=zproxy:w43 scripts/dev/regress.sh extsub1 subn1 subl1 ui`（如果新建了 suborder1 也一起跑），最多 3 个并发。
- **文档**：API.md、DB.md、DESIGN.md、CHANGELOG [Unreleased]。

交付：AGENTS.md 格式报告，附截图路径。继续当前任务直到完成。
