# TD1：流量明细多维度（主控后端）

负责会话：T7　迁移编号：**00022**　允许修改契约：否

规格见 `docs/design/plans.md` §3。

## 任务
1. 迁移：`user_ip_daily`（user_id, day, ip, first_seen, last_seen, max_conns）、`traffic_peak_hourly`（user_id, inbound_id, hour, peak_up, peak_down）、`node_peak_hourly`（node_id, hour, peak_rx, peak_tx）。
2. 入库：TrafficReport.Online[].IPs → user_ip_daily；TrafficItem.Peak* → traffic_peak_hourly（max 合并）；心跳 NetRx/TxBps → node_peak_hourly。Agent 侧的峰值采样由 T4（PK3）实现，你只做主控侧，旧 Agent 峰值为 0 要兼容。
3. 查询 API（区间、节点、用户筛选；大区间性能：用天表，避免扫小时表）：
   - `/api/traffic/servers`：网卡总量、代理 / 转发 / 出站 / 其他拆分、每日序列；
   - `/api/traffic/users`、`/api/traffic/inbounds`（含用户排行）；
   - `/api/traffic/ips`（含 ipgeo 归属地与运营商，批量查询复用 F4）；
   - `/api/traffic/peaks`（用户 × 入站、节点网卡）；
   - `/api/traffic/forwards`、`/api/traffic/unattributed`。
   文档写进 `docs/design/td-api.md`。
4. 保留策略接入现有清理任务，设置项可调。
5. 测试：单测 + 在已有 e2e 上加断言或新 `scripts/dev/e2e-td1.sh`：跑流量后各接口有数据，IP 维度能看到客户端容器 IP。
