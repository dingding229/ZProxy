# PK1：套餐与用户套餐（主控后端）

负责会话：后端（318abb29）　允许修改契约：否（契约已由 Claude 改好）　迁移编号：**00020**

先完整阅读 `docs/design/plans.md` §1、§5，这是本任务的规格。

## 任务
1. 迁移 `00020_plans.sql`：`plans`、`plan_inbounds`、`user_plans`、`user_plan_usage`、`events`（字段见设计 §1）。
2. store（按领域分文件 `plans.go`、`user_plans.go`、`events.go`）：CRUD、周期计算（monthly/days/none、绑定日、当月无该日取月末）、用量累加（事务内，与现有 traffic 入库同一事务或紧随其后，保证不重不漏）。
3. 访问规则（§1.3）接入 `configbuild`：有套餐用户只按 active 套餐并集授权；无套餐用户保持原行为。UserCred 填 `RateUpBps/RateDownBps/MaxConns`（rate_mbps×125000）。
4. 扣费（§1.3 第 3、4 条）接入 traffic.report 入库流程。
5. 状态机（§1.4）：每分钟任务 + 入库后增量判定；状态变化时对受影响节点 revision+1 并推送配置；写 events（80%、100%、即将到期 N 天（设置项，默认 3）、已到期、状态变化）。
6. API（全部写审计）：
   - `GET/POST/PUT/DELETE /api/plans`，`POST /api/plans/{id}/sync`（同步到全部实例）；
   - `GET/POST /api/users/{id}/plans`，`PUT/DELETE /api/user-plans/{id}`，`POST /api/user-plans/{id}/renew`（days 或按模板默认）、`/add-traffic`、`/reset-usage`、`/enable`、`/disable`；
   - `GET /api/user-plans/{id}/periods`（往期用量）；
   - 用户列表、用户详情返回各套餐摘要（名称、本周期已用/额度、到期、状态）；
   - `GET /api/events`（分页、按类型/用户过滤）。
   在 `docs/design/plans-api.md` 写 API 文档（请求/响应示例），供 UI 会话使用。
7. 测试：store 与周期计算单测（含月末、闰年、绑定日、时区按设置）；扣费与多套餐 priority；状态机；并发入库 `-race`。
   新 e2e `scripts/dev/e2e-pk1.sh`（支持槽位）：建两个套餐（一个 1 MB 额度）→ 用户持有两份 → 用超额度那份覆盖的入站跑流量直到 exhausted → 断言该入站连不上、另一套餐的入站仍可用 → 加流量后恢复 → 到期后不可用 → 续期恢复。加入 regress 列表。
8. 回归：`scripts/dev/regress.sh` 全量（可与他人并行，用槽位）。

## 注意
- T6 同时在改订阅（SEC1），T4 在改 Agent 限速（PK3），T5 在做服务器额度（SQ1，00021），T7 在做流量明细（TD1，00022）。不要改他们的文件；有接口依赖在报告里写明。
- 迁移号可能与别人并行产生的乱序：测试一律用全新数据库。
