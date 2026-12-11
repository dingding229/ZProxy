# USERBATCH1：用户批量操作

工作目录 `.wt/w4`，分支 `user-batch`（基于 int19）。前后端都由本会话做。不改契约文件、不需要迁移、Agent 无改动。

## 1. 后端
`POST /api/users/batch`（管理员登录态，沿用 CSRF/会话校验；受理体上限沿用 decodeJSON）：
```json
{"request_id":"uuid","dry_run":true,"user_ids":[1,2],"action":"renew","params":{}}
```
| action | params | 说明 |
|---|---|---|
| enable / disable | — | 已是目标状态 → skipped |
| renew | plan_id（0 = 名下全部套餐）、days（1–3650） | 语义同 RenewUserPlan；永久套餐 skipped |
| add_traffic | plan_id、bytes（>0，≤ 1 PiB，防溢出） | 不限量套餐 skipped |
| reset_usage | plan_id | |
| assign_plan | plan_id、expires（template / days / permanent）、priority | 已有同模板套餐 skipped，除非 allow_duplicate=true |
| change_plan | from_plan_id、to_plan_id、keep_expiry（默认 true） | 同一事务里替换该用户所有 from 实例；to 已存在则跳过；用量从 0 开始，预览必须写明 |
| delete | confirm_count 必须等于 user_ids 去重后的数量 | |

规则：
1. user_ids 去重，1–500 个；未知字段、未知 action、参数越界一律 400，且**在任何写入前**全部校验完。
2. **按用户独立成败**：一个用户内是一个事务，一个失败不影响其他人。返回 `{batch_id, summary:{ok,skipped,failed}, results:[{user_id,name,status:"ok|skipped|failed",code,message,before,after}]}`；message 用中文，内部错误不外泄。
3. `dry_run=true` 走同一套判断但不写库、不下发、不记审计，返回同结构（before/after 给出到期日、额度、状态）。预览与执行共用代码，不得写两份判断。
4. **受影响节点合并后只 applyChange 一次**，EvaluateUsers 一次传全部用户；disable/delete 与单个接口同样的断连效果。
5. 幂等：同一 request_id + 相同请求体在 10 分钟内重发，返回第一次的结果、不重复执行（续期、加流量重复执行就是事故）；同 id 不同请求体 → 409。内存表即可，限 1000 条。仍在执行时的重发 → 409 batch_in_progress。dry_run 不占用 id。
6. 同一时刻只跑一个批量（mutex），另一个请求 → 409。浏览器断开不中断执行（context.WithoutCancel + 2 分钟上限）；到时未处理的用户标 failed/timeout，已完成的照实返回。
7. 审计：一条 `user.batch`（action、人数、ok/skipped/failed、batch_id），并为每个成功用户记录与单个接口相同的动作 + batch_id。变更历史、events（plan_status_changed）与单个接口一致。
8. **复用**：把 users.go / plans_user.go 里「改库 + Evaluate + 下发 + 审计」的重复段抽成内部函数，单个接口与批量接口共用；单个接口对外行为不变。

## 2. 前端（用户页）
- 桌面表格首列复选框 + 表头全选（只选当前筛选结果）；手机卡片同样可选（先点「选择」进入多选模式）。切搜索/筛选保留已选，离开页面清空；被删的用户自动移出。
- 选中后底部出现批量栏：「已选 N 人」· 启用 · 停用 · 续期 · 加流量 · 更多（开通套餐、换套餐、重置用量、删除）· 取消选择。手机不得遮住底部菜单，390 宽不横向溢出。
- 每个动作一个弹窗：填参数 → 「预览」（dry_run）→ 列表显示每人前后变化、会跳过的人和原因、汇总 → 「确认执行」。参数改动后必须重新预览。停用/换套餐/重置用量用醒目提示；删除需输入人数确认。
- 执行中不可关；完成后显示成功/跳过/失败，失败可「只重试失败的」（新 request_id）；网络超时用**同一个 request_id** 重试。成功后刷新用户与套餐缓存。
- 复用现有 Dialog/Button/Checkbox/Table/ConfirmDialog、useModalDirty（若 int19 已有）；check-buttons、check-dirty 必须过。

## 3. 测试
- 单元（-race）：每个 action 正常/跳过/失败；部分失败互不影响；dry_run 零写入；幂等重发、并发两批；500 上限；change_plan 事务回滚；加流量溢出；applyChange 只触发一次。
- 新 e2e `scripts/dev/e2e-ub1.sh`（支持槽位）：3 用户真实连接 → 批量停用后全部断开且连不上 → 批量启用恢复；批量续期使 expired 变 active 且能连；重发同 request_id 到期日不再增加；批量删除。加入 regress.sh。
- smoke.mjs 加用例：选 2 人 → 续期预览 → 执行 → 列表变化；删除确认；390 宽不溢出。
- 跑 build/vet/-race、web build/lint、e2e-ub1、相关 pk1、regress ui；截 1440/390 各状态图到 `.devdata/shots-ub1/`，自己看过再交。

报告以「## 完成情况」开头逐条对应。
