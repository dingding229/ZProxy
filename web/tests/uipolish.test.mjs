import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'

const webRoot = path.resolve(import.meta.dirname, '..')
const readWeb = (rel) => fs.readFileSync(path.join(webRoot, rel), 'utf8')

test('UIPOLISH #1: AppLayout, TrafficServersTab, ConnectionsPage, DashboardPage guard loading states against fake 0 / 不限量', () => {
  const layout = readWeb('src/components/AppLayout.tsx')
  assert.match(layout, /const nodesReady = nodesQ\.data !== undefined/, 'AppLayout should track nodesReady')
  assert.match(layout, /count:\s*nodesReady \? nodes\.length : undefined/, 'sidebar nodes badge must hide while loading')
  assert.match(layout, /nodesReady \? `\$\{onlineNodes\}\/\$\{nodes\.length\}` : '—'/, 'top-left pill must render — while loading')

  const serversTab = readWeb('src/pages/traffic/TrafficServersTab.tsx')
  assert.match(serversTab, /nodesLoaded\?:\s*boolean/, 'TrafficServersTab should accept nodesLoaded')
  assert.match(serversTab, /!nodesLoaded \?/, 'TrafficServersTab must render skeleton instead of 不限量 while nodes load')

  const connsPage = readWeb('src/pages/ConnectionsPage.tsx')
  assert.match(connsPage, /nodesQ\.data !== undefined \? onlineNodes\.length : '—'/, 'ConnectionsPage subtitle must render — while nodes load')

  const dashKpi = readWeb('src/pages/dashboard/DashboardKpiRow.tsx')
  assert.match(dashKpi, /overview \?[\s\S]*fmtBytes\(todayTotal\)[\s\S]*'—'/, 'DashboardKpiRow today traffic must render skeleton or — while overview loads')
  assert.match(dashKpi, /overview \?[\s\S]*fmtBytes\(monthTotal\)[\s\S]*'—'/, 'DashboardKpiRow month traffic must render skeleton or — while overview loads')
})

test('UIPOLISH #2: chart helpers compute dynamic Y pad, deduplicate/thin X ticks, and zero-fill hourly/daily traffic series', () => {
  const nice = readWeb('src/components/charts/nice-ticks.ts')
  assert.match(nice, /export function computeYAxisPadLeft\(/, 'should export computeYAxisPadLeft')
  assert.match(nice, /export function selectXAxisTicks\(/, 'should export selectXAxisTicks')
  assert.match(nice, /export function fillTrafficSeries\(/, 'should export fillTrafficSeries')

  for (const chartFile of [
    'src/components/charts/AreaChart.tsx',
    'src/components/charts/StackedSeriesChart.tsx',
    'src/components/charts/BarChart.tsx',
    'src/components/charts/LatencyChart.tsx',
  ]) {
    const src = readWeb(chartFile)
    assert.match(src, /computeYAxisPadLeft\(/, `${chartFile} must use dynamic Y-axis padding`)
    assert.match(src, /selectXAxisTicks\(/, `${chartFile} must use selectXAxisTicks`)
  }

  const dash = readWeb('src/pages/DashboardPage.tsx')
  assert.match(dash, /fillTrafficSeries\(pts,\s*\{\s*granularity:\s*'hour',\s*count:\s*24/, 'Dashboard 24h traffic must zero-fill 24 hours')

  const fwdDetail = readWeb('src/pages/ForwardDetailPage.tsx')
  assert.match(fwdDetail, /fillTrafficSeries\(pts,/, 'ForwardDetailPage traffic trend must zero-fill missing hours/days')
})

test('UIPOLISH #3 & #4: never-connected nodes show 等待接入 and online rev=0 access control shows 待命（尚无入站）', () => {
  const helper = readWeb('src/lib/nodeStatus.ts')
  assert.match(helper, /export function isNodeNeverConnected\(/, 'should export isNodeNeverConnected')
  assert.match(helper, /export function getNodeConnectionState\(/, 'should export getNodeConnectionState')
  assert.match(helper, /export function summarizeNodeStates\(/, 'should export summarizeNodeStates')
  assert.match(helper, /export function getNodeAccessControlDisplay\(/, 'should export getNodeAccessControlDisplay')
  assert.match(helper, /待命（尚无入站）/, 'online revision=0 node should show 待命（尚无入站）')

  for (const rel of [
    'src/pages/NodesPage.tsx',
    'src/pages/nodes/NodesMobileList.tsx',
    'src/pages/DashboardPage.tsx',
    'src/components/nodes/NodeDetailHeader.tsx',
    'src/components/nodes/NodeKpiRow.tsx',
  ]) {
    const src = readWeb(rel)
    assert.match(src, /等待接入/, `${rel} must display 等待接入 for never-connected nodes`)
  }

  const overview = readWeb('src/components/nodes/NodeOverviewTab.tsx')
  assert.match(overview, /getNodeAccessControlDisplay\(node\)/, 'NodeOverviewTab must use getNodeAccessControlDisplay')
})

test('UIPOLISH #5: IssuesTab avoids mid-word break-all, clarifies error vs warning counts, and formats transient reconnects', () => {
  const issues = readWeb('src/components/logs/IssuesTab.tsx')
  assert.doesNotMatch(issues, /\bbreak-all\b/, 'IssuesTab must not use break-all which splits words like E OF / Aw ay')
  assert.match(issues, /break-words \[overflow-wrap:anywhere\]/, 'IssuesTab should break at word boundaries first')
  assert.match(issues, /个错误 · /, 'IssuesTab summary must clarify error vs warning counts')
  assert.match(issues, /formatIssueDisplay\(/, 'IssuesTab must use formatIssueDisplay')

  const fmt = readWeb('src/lib/issueFormat.ts')
  assert.match(fmt, /与主控连接中断，已自动重连/, 'issueFormat must provide Chinese summary for transient reconnects')
  assert.match(fmt, /cloudflare\\s\+websocket\\s\+proxy\\s\+restarting/i, 'issueFormat must match Cloudflare WS proxy restart')
  assert.match(fmt, /master\\s\+shutting\\s\+down/i, 'issueFormat must match master shutting down')
})

test('UIPOLISH #6: ConnectionsPage explains Snell empty destination with Tooltip', () => {
  const connsApi = readWeb('src/api/conns.ts')
  assert.match(connsApi, /Snell 连接不提供实时目标，可在访问记录查看/, 'EMPTY_CONN_DEST_HINT must mention access logs')

  const connsPage = readWeb('src/pages/ConnectionsPage.tsx')
  assert.match(connsPage, /<Tooltip content=\{EMPTY_CONN_DEST_HINT\}/, 'ConnectionsPage must render Portal Tooltip for Snell destination')
})

test('UIPOLISH #7: unassigned port-range forward displays 未分配用户，暂不探测 and names have hover titles', () => {
  const relays = readWeb('src/lib/relays.ts')
  assert.match(relays, /'no_users'/, 'relays.ts should support no_users latency kind')
  assert.match(relays, /fwd\.no_assigned_users/, 'relays.ts should check fwd.no_assigned_users')

  const shared = readWeb('src/components/forwards/ForwardShared.tsx')
  assert.match(shared, /未分配用户，暂不探测/, 'ForwardLatencyCell must render 未分配用户，暂不探测')

  const subCards = readWeb('src/pages/forwards/ForwardDetailSubCards.tsx')
  assert.match(subCards, /未分配用户，暂不探测/, 'ForwardDetailSubCards must render 未分配用户，暂不探测')

  const nodeFwds = readWeb('src/components/nodes/NodeForwardsCards.tsx')
  assert.match(nodeFwds, /title=\{f\.name\}/, 'NodeForwardsCards forward name must have hover title')
})

test('UIPOLISH #8: QuotaProgressBar keeps percentage in a fixed non-wrapping slot', () => {
  const bar = readWeb('src/components/common/QuotaProgressBar.tsx')
  assert.match(bar, /justify-between gap-2/, 'QuotaProgressBar should use fixed left/right flex layout')
  assert.match(bar, /shrink-0 whitespace-nowrap[\s\S]*usedPct\.toFixed\(1\)\}%/, 'percentage must stay shrink-0 whitespace-nowrap')
})
