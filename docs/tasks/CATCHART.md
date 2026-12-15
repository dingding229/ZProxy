# CATCHART：分类图表名称重叠、提示框被裁切

工作目录：/Volumes/SSD/项目/ZProxy/.wt/w64（分支 catchart，基于 integ1011）。只在这里改，不要 commit。遵守 AGENTS.md：本地禁止编译、构建、测试，全部走 scripts/dev/*.sh；先跑 scripts/dev/web.sh install。只改前端。

## 现象
用户详情「流量分布」（web/src/pages/users/UserTrafficAndInboundsGrid.tsx）按入站显示时：
- 底部名称「节点/入站标识」很长，互相重叠且两端被截断；
- 悬停提示框右侧超出卡片被裁掉，因为 clampTooltipLeft 固定按 156px 计算，实际宽度随名称变长；
- 名称用的是含旧端口的内部标识（demo-anytls-443）。

## 要求
1. 新增分类用的横向堆叠条形图组件 `CategoryBarChart`：每行为名称（左，完整显示，过长省略并有 title）、上下行堆叠条、合计值与占比；按合计从大到小；默认前 10，其余合并为「其他 N 项」并可展开。行高固定，1–3 项时也不显空，卡片高度随内容但与同行卡片等高。0 值项不画条，只显示 0 B。支持键盘聚焦与悬停提示（下行、上行、合计）。
2. 以下分类数据改用它：UserTrafficAndInboundsGrid 的「按入站」「按节点」；TrafficUsersInboundsTabs 两处；TrafficExtraTabs 转发一处；PortalOverviewTab、PortalUsageTab 若类别是名称而不是日期也改。时间序列（按小时、按天、趋势）继续用竖柱/面积图。
3. 名称：入站用入站显示名（display name），节点名作为次要小字；找不到入站时才回退到标识；图例、提示框一致。两个入站同名时靠节点名区分。
4. 通用提示框：抽一个共用组件或 hook，渲染后测量真实宽度再定位，始终留在图表容器内（左右各 ≥8px），最大宽度为容器减 16px，超长名称换行或省略；AreaChart、BarChart、StackedSeriesChart、LatencyChart 全部改用，删除写死的宽度。首次显示不能闪到错误位置。
5. selectXAxisTicks 的最小间距应按标签真实文本宽度计算，不只是固定 56px，保证任何竖柱图标签不重叠、首尾不裁切。
6. 亮暗色；390px 无横向溢出，窄屏名称放在条的上方。

## 测试
- node --test：排序、合并其他、占比、提示框定位边界、标签宽度抽稀。
- smoke.mjs：用户详情拦截接口返回 4 个长名称入站，断言名称两两不重叠、提示框完全在卡片内；对 5 个使用处各做一次相同检查。截图 1440 亮/暗与 390px，自己先看图再交付。构建镜像后跑 `UI_SMOKE_IMAGE=zproxy:w64 scripts/dev/regress.sh ui`。
- lint、build 通过。更新 CHANGELOG 的 [Unreleased]，不写版本号。只用示例名与文档保留地址。

完成后按 AGENTS.md 格式交付报告。
