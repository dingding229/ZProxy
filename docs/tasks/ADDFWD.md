# ADDFWD：添加转发的选项与编辑转发对齐

工作区：/Volumes/SSD/项目/ZProxy/.wt/w48（分支 addfwd，基于 main 40e89e0）。首次先 `scripts/dev/web.sh install`。

## 问题
「编辑转发」（ForwardFormDialog + ForwardRelayFormFields）有：名称、入口 IP、出口 IP、协议、启用、健康检查、连接日志、对外端口映射、备注。
「添加转发」（AddRelayDialog + AddRelayFormBody）只有节点、目标、端口、协议，以及折叠区里一个手填的「监听 IP」文本框。用户必须先添加再编辑才能设置。
根因是两套表单各写各的；创建接口 `internal/master/server/relays.go`（两处 items：入站中转约 :209、链式约 :363）也没有开放 health_check / conn_log / enabled / remark，而 `store.RelayCreateItem` 已支持。

## 要求
1. 后端：两个创建接口的 items 增加可选字段 `health_check`、`conn_log`、`enabled`（指针，缺省保持现有默认：true / false / true）、`remark`（校验与编辑接口一致）。不传时行为不变。确认入站中转路径的 store 插入也真正使用这些字段；`enabled=false` 创建后不下发、不进订阅，与编辑后停用一致。API.md 同步。
2. 前端「添加转发」（从转发页打开）补齐，字段顺序、文案、控件与编辑一致：
   - 名称（可选，留空自动生成，占位提示写明）
   - 入口 IP（ForwardListenIPField，用所选转发节点的 local_addrs，替换原折叠区手填的「监听 IP」）与起始端口并排
   - 出口 IP（ForwardSendThroughField，旧 Agent 置灰提示）
   - 协议、启用该转发、启用健康检查、记录连接日志、高级选项（对外端口映射）、备注
   - 切换转发节点时，入口/出口 IP 若不属于新节点，重置为默认，不能把上一个节点的 IP 提交上去
3. 从入站详情打开的多选节点模式：每个勾选的节点下可展开设置自己的入口 IP、出口 IP、对外端口；启用、健康检查、连接日志、备注为整批共用。去掉原来全局手填的监听 IP。
4. 把这些公共字段抽成一个共享组件，添加和编辑都用它，避免以后再次不一致。编辑表单的现有行为不变。检查普通转发（ForwardGenericFormFields）的添加与编辑是否也有差异，有就一并补齐。
5. 用户截图里编辑表单的「出口 IP（源地址）」下拉框是空白的，没有显示「自动（系统默认）」或 IP（也可能是用户截图时打了码）。请核实 value 为空串、以及节点数据尚未加载时的显示，确有空白就修，并在报告说明结论。
6. 弹窗内容变长后：内容区滚动、底部按钮固定可见；390px 宽无横向溢出；亮/暗色正常。脏检查（未保存提示）覆盖新字段；关闭重开后恢复默认值。
7. 测试：
   - Go 单测：两个创建接口传入/不传新字段的落库结果。
   - 前端单测：提交 payload 组装、切换节点重置 IP。
   - UI 冒烟：添加转发弹窗里断言上述字段都在，填写后创建，再打开编辑，断言值一致。
8. CHANGELOG `## [Unreleased]` 下「### 修复」加一条。不写版本号，不改 package.json。

## 验收（都在测试服务器上通过脚本执行）
- `go.sh vet/build`、`CGO_ENABLED=1 scripts/dev/go.sh test -race` 相关包
- `web.sh run lint`、`run build`、`node --test tests/*.test.mjs`
- 构建 e2e-ui 镜像后 `regress.sh ui fwdip1 fwdhop1` 通过
- 截图：添加转发（亮色 1440、390px）、入站详情多选模式（亮色）各一张，报告给出路径

不要提交 git；不要改 wire/core/00001_init.sql。其他会话同时在 w46、w47 工作，只动 w48。按 AGENTS.md 格式交付报告。
