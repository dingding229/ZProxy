# NR1：手动设置节点所在地区（国旗）

## 背景
入站自动名称「国旗 节点名 | 协议」的国旗来自节点公网 IP 的归属地（`internal/master/server/inbound_name.go` `nodeFlagEmoji`）。
生产节点「V.PS JP」（IP 归属地库判为 NL）显示 🇳🇱，实际在日本。需要允许管理员手动指定节点地区。

## 要求
1. **数据**：新迁移 `migrations/sqlite/00036_node_region.sql`：`ALTER TABLE nodes ADD COLUMN country_code TEXT NOT NULL DEFAULT ''`（仅 ADD COLUMN，带 Down）。store `Node` 增加 `CountryCode`，所有读写节点的 SQL 同步。
2. **API**：`POST/PUT /api/nodes`、`GET /api/nodes[/{id}]` 支持 `country_code`：空串 = 自动（按 IP 归属地）；否则必须是两位 ISO 3166-1 alpha-2（大小写不敏感，存大写，`ipgeo.CountryFlagEmoji` 能生成国旗），非法返回 400 `invalid_country_code`。GET 额外返回只读 `effective_country_code`（手动优先，否则 IP 归属地，查不到为空）。更新 `docs/API.md`。
3. **国旗来源**：`nodeFlagEmoji` 优先用 `node.CountryCode`；手动设置时不依赖 ipgeo 可用与公网 IP（backfill 的 `ipgeoAvailable` / `nodeHasQueryablePublicIP` 前置条件对手动地区节点放宽）。
4. **已有入站名称跟随**：节点 `country_code` 或节点名变化后，对该节点下仍为「自动格式」的入站名称重新生成国旗：
   - 判定自动格式：名称等于 `formatAutoInboundName(旧国旗, 旧节点名, 协议标签)`，或其 `pickUniqueAutoInboundName` 生成的带序号变体；旧国旗可为空（无旗）。
   - 用新国旗/新节点名重算并保证节点内唯一；用户自定义过的名称不动。
   - 在同一事务内完成并写 V9D 配置历史（若节点/入站更新已有历史记录机制，确认 `country_code` 字段进入 diff 与回滚；回滚节点地区后名称同样按此规则跟随）。
   - 名称变化后触发订阅/配置下发的既有流程（与修改入站名称一致）。
5. **前端**：节点新建/编辑表单加「所在地区」下拉：第一项「自动（按 IP 归属地：🇳🇱 荷兰）」，其后为常用国家/地区（国旗 + 中文名 + 代码，可搜索；至少含 JP HK TW SG KR US GB DE NL FR CA AU RU IN MY TH VN PH ID TR AE BR，其余支持手输两位代码）。节点列表/详情中显示国旗处使用 `effective_country_code`。复用现有组件与样式，三视口无溢出。
6. **测试**：
   - store/迁移测试；API 校验（合法/非法/空串）；
   - 设置 JP 后自动名称 `🇳🇱 V.PS JP | Snell` → `🇯🇵 V.PS JP | Snell`，自定义名称不变，带序号变体也跟随；清空恢复自动；
   - ipgeo 不可用时手动地区仍生效；-race。
   - `scripts/dev/ui-smoke/smoke.mjs` 若有节点表单交互则补充地区选择检查。
7. CHANGELOG `[Unreleased]` 主控段一条。

## 验证
- `scripts/dev/go.sh vet ./...`、`CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./internal/master/...`
- `scripts/dev/web.sh run lint && scripts/dev/web.sh run build`
- `scripts/dev/regress.sh nf1 m7 v9d ui`

## 约束
主仓库 `/Volumes/SSD/项目/ZProxy` 工作；不得 commit；不改契约文件；只做本任务范围。Agent 无改动。
