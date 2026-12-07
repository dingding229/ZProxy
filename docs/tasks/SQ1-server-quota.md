# SQ1：服务器流量额度（主控后端）

负责会话：T5　迁移编号：**00021**　允许修改契约：否

规格见 `docs/design/plans.md` §2。

## 任务
1. 迁移：`nodes` 新列与 `node_quota_periods` 表。
2. 网卡累计差值入库：确认现有 `node_traffic_daily` 的写入逻辑，处理计数回绕（Agent 重启 / 机器重启），心跳丢失时不重复计。
3. 周期计算、校准值、往期结余归档、近 7 天日均预测（预计用完日期、重置前会不会用完）。
4. 超额动作 `disable_inbounds`：暂停该节点所有入站（revision+1），重置后恢复；节点详情显示原因；写 events（表由 PK1 创建，若尚未合入，先在你的迁移里 `CREATE TABLE IF NOT EXISTS events (...)`，字段与 plans.md §1.4 一致，并在报告中说明）。
5. API：节点创建/更新支持额度字段；`GET /api/nodes/{id}/quota`（本周期、预测、往期）；节点列表返回额度摘要。文档写进 `docs/design/plans-api.md` 的「服务器额度」一节（PK1 也在写该文件，用独立小节，避免覆盖：建议先写 `docs/design/sq-api.md`，最后由 Claude 合并）。
6. 测试：单测（回绕、月末重置、校准、预测）；e2e `scripts/dev/e2e-sq1.sh`（槽位）：设很小的额度 + disable_inbounds，跑流量超额后入站被停，改重置日/清用量后恢复。
