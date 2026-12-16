import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import {
  aggregateProtocolShares,
  allocateProtocolBreakdownRows,
  computeBalancedRankLimit,
  computeInsightsRowLimit,
  visibleSubNodes,
  computeComparisonDelta,
  computeSharePct,
  findTightestQuotaNode,
  sortExpiryAndQuotaEntries,
  summarizeProbeQualityByNode,
  summarizeProbeQualityByTarget,
} from '../src/lib/dashboard.ts'

const webRoot = path.resolve(import.meta.dirname, '..')
const readWeb = (rel) => fs.readFileSync(path.join(webRoot, rel), 'utf8')

test('OVERVIEW: computeComparisonDelta handles positive, negative, flat, and missing baseline', () => {
  assert.equal(computeComparisonDelta(100, null), null)
  assert.equal(computeComparisonDelta(100, undefined), null)
  assert.equal(computeComparisonDelta(100, 0), null)
  assert.equal(computeComparisonDelta(-1, 100), null)

  const up = computeComparisonDelta(125, 100)
  assert.deepEqual(up, { pct: 25, text: '+25.0%', direction: 'up' })

  const down = computeComparisonDelta(75, 100)
  assert.deepEqual(down, { pct: -25, text: '-25.0%', direction: 'down' })

  const flat = computeComparisonDelta(100.01, 100)
  assert.deepEqual(flat, { pct: 0, text: '0.0%', direction: 'flat' })
})

test('OVERVIEW: computeSharePct clamps to [0, 100] and guards zero total', () => {
  assert.equal(computeSharePct(50, 0), 0)
  assert.equal(computeSharePct(0, 100), 0)
  assert.equal(computeSharePct(25, 100), 25)
  assert.equal(computeSharePct(150, 100), 100)
})

test('OVERVIEW: findTightestQuotaNode picks highest used ratio and breaks ties by used bytes', () => {
  assert.equal(
    findTightestQuotaNode([
      { id: 1, name: 'Demo HK', quota_bytes: 0 },
      { id: 2, name: 'Demo JP', quota: null },
    ]),
    null,
  )

  const best = findTightestQuotaNode([
    { id: 1, name: 'Demo HK', quota: { quota_bytes: 1000, used_bytes: 500, exceeded: false } },
    { id: 2, name: 'Demo JP', quota: { quota_bytes: 2000, used_bytes: 1600, exceeded: false } },
    { id: 3, name: 'Demo SG', quota: { quota_bytes: 1000, used_bytes: 800, exceeded: false } },
  ])
  assert.ok(best)
  assert.equal(best.id, 2)
  assert.equal(best.name, 'Demo JP')
  assert.equal(best.usedPct, 80)
  assert.equal(best.exceeded, false)
})

test('OVERVIEW: aggregateProtocolShares merges case-insensitively and sorts descending', () => {
  assert.deepEqual(aggregateProtocolShares([]), [])
  assert.deepEqual(aggregateProtocolShares([{ protocol: 'vless', totalBytes: 0 }]), [])

  const shares = aggregateProtocolShares([
    { protocol: 'VLESS', totalBytes: 300, up: 100, down: 200 },
    { protocol: 'vless', totalBytes: 200, up: 50, down: 150 },
    { protocol: 'trojan', totalBytes: 500, up: 200, down: 300 },
  ])
  assert.equal(shares.length, 2)
  assert.equal(shares[0].protocol, 'trojan')
  assert.equal(shares[0].bytes, 500)
  assert.equal(shares[0].up, 200)
  assert.equal(shares[0].down, 300)
  assert.equal(shares[0].count, 1)
  assert.equal(shares[0].sharePct, 50)
  assert.equal(shares[1].protocol, 'vless')
  assert.equal(shares[1].bytes, 500)
  assert.equal(shares[1].up, 150)
  assert.equal(shares[1].down, 350)
  assert.equal(shares[1].count, 2)
  assert.equal(shares[1].sharePct, 50)
})

test('OVERVIEW: computeBalancedRankLimit caps larger side when counts are lopsided', () => {
  assert.equal(computeBalancedRankLimit(20, 15), 10)
  assert.equal(computeBalancedRankLimit(10, 2), 5)
  assert.equal(computeBalancedRankLimit(3, 12), 5)
  assert.equal(computeBalancedRankLimit(7, 15), 7)
  assert.equal(computeBalancedRankLimit(0, 8), 10)
})

test('OVERVIEW: summarizeProbeQualityByTarget expands per node x target worst-first', () => {
  const rows = summarizeProbeQualityByTarget([
    { node_id: 1, node_name: 'Demo HK', target_id: 1, target_name: 'Target A', avg_ms: 40, loss_pct: 0, has_data: true },
    { node_id: 1, node_name: 'Demo HK', target_id: 2, target_name: 'Target B', avg_ms: 120, loss_pct: 5, has_data: true },
    { node_id: 1, node_name: 'Demo HK', target_id: 3, target_name: 'Target C', avg_ms: 0, loss_pct: 0, has_data: false },
  ])
  assert.equal(rows.length, 2)
  assert.equal(rows[0].targetName, 'Target B')
  assert.equal(rows[1].targetName, 'Target A')
})

test('OVERVIEW: summarizeProbeQualityByNode ranks worst loss/latency first and ignores empty cells', () => {
  const res = summarizeProbeQualityByNode([
    { node_id: 1, node_name: 'Demo HK', avg_ms: 40, loss_pct: 0, has_data: true },
    { node_id: 1, node_name: 'Demo HK', avg_ms: 60, loss_pct: 0, has_data: true },
    { node_id: 2, node_name: 'Demo US', avg_ms: 180, loss_pct: 5, has_data: true },
    { node_id: 3, node_name: 'Demo JP', avg_ms: 0, loss_pct: 0, has_data: false },
  ])
  assert.equal(res.length, 2)
  assert.equal(res[0].nodeId, 2)
  assert.equal(res[0].avgMs, 180)
  assert.equal(res[0].lossPct, 5)
  assert.equal(res[1].nodeId, 1)
  assert.equal(res[1].avgMs, 50)
  assert.equal(res[1].targetCount, 2)
})

test('OVERVIEW: sortExpiryAndQuotaEntries sorts by severity then urgencyScore ascending', () => {
  const sorted = sortExpiryAndQuotaEntries([
    {
      key: 'a',
      kind: 'node_quota',
      title: 'Demo SG',
      subtitle: '',
      badgeText: '70%',
      severity: 'info',
      urgencyScore: 15,
      to: '/nodes/$nodeId',
    },
    {
      key: 'b',
      kind: 'cert',
      title: 'Cert A',
      subtitle: '',
      badgeText: '2 天',
      severity: 'critical',
      urgencyScore: 2,
      to: '/certificates/$certificateId',
    },
    {
      key: 'c',
      kind: 'user_plan',
      title: 'Alice',
      subtitle: '',
      badgeText: '5 天',
      severity: 'warning',
      urgencyScore: 5,
      to: '/users/$userId',
    },
    {
      key: 'd',
      kind: 'user_plan',
      title: 'Bob',
      subtitle: '',
      badgeText: '1 天',
      severity: 'critical',
      urgencyScore: 1,
      to: '/users/$userId',
    },
  ])
  assert.deepEqual(
    sorted.map((x) => x.key),
    ['d', 'b', 'c', 'a'],
  )
})

test('OVERVIEW: layout widens only DashboardPage and removes old 3 blocks & unused queries', () => {
  const layout = readWeb('src/components/AppLayout.tsx')
  assert.match(
    layout,
    /pathname === '\/' \|\| pathname === '' \|\| pathname\.startsWith\('\/topology'\)\s*\?\s*'max-w-\[1920px\]'\s*:\s*'max-w-\[1280px\]'/,
    'AppLayout should widen only overview and topology to 1920px and keep 1280px on other pages',
  )

  const dash = readWeb('src/pages/DashboardPage.tsx')
  assert.doesNotMatch(dash, /data-card="version-upgrade"/, 'version banner must be removed')
  assert.doesNotMatch(dash, /DashboardNodeHealthSection/, 'node health card must be removed')
  assert.doesNotMatch(dash, /useAuditLogs/, 'audit logs request must be removed from overview')
  assert.doesNotMatch(dash, /getBatchNodeMetrics/, 'batch metrics request must be removed from overview')
  assert.equal(
    fs.existsSync(path.join(webRoot, 'src/pages/dashboard/DashboardNodeHealthSection.tsx')),
    false,
    'DashboardNodeHealthSection.tsx should be deleted',
  )
})

test('OVERVIEW: visibleSubNodes drops hidden subscription nodes and keeps order', () => {
  const out = visibleSubNodes([{ id: 1, visible: true }, { id: 2, visible: false }, { id: 3, visible: true }])
  assert.deepEqual(out.map((x) => x.id), [1, 3])
})

test('INSIGHTGAP: computeInsightsRowLimit computes unified K in [3, 6] or single-card count <= 6', () => {
  // 两张卡均有数据：clamp(min(p, e), 3, 6)
  assert.equal(computeInsightsRowLimit(6, 8), 6)
  assert.equal(computeInsightsRowLimit(8, 10), 6)
  assert.equal(computeInsightsRowLimit(4, 7), 4)
  assert.equal(computeInsightsRowLimit(3, 8), 3)
  assert.equal(computeInsightsRowLimit(6, 3), 3)
  assert.equal(computeInsightsRowLimit(1, 8), 3)
  assert.equal(computeInsightsRowLimit(6, 1), 3)
  assert.equal(computeInsightsRowLimit(1, 1), 3)

  // 仅单张卡有数据：取自身条数，最多 6
  assert.equal(computeInsightsRowLimit(8, 0), 6)
  assert.equal(computeInsightsRowLimit(0, 8), 6)
  assert.equal(computeInsightsRowLimit(2, 0), 2)
  assert.equal(computeInsightsRowLimit(0, 1), 1)
  assert.equal(computeInsightsRowLimit(0, 0), 3)
})

test('INSIGHTGAP: allocateProtocolBreakdownRows distributes rows by K and protocol count with water-filling', () => {
  assert.deepEqual(allocateProtocolBreakdownRows([8], 6), [6])
  assert.deepEqual(allocateProtocolBreakdownRows([4], 6), [4])
  assert.deepEqual(allocateProtocolBreakdownRows([4], 3), [3])
  assert.deepEqual(allocateProtocolBreakdownRows([5, 5], 6), [3, 3])
  assert.deepEqual(allocateProtocolBreakdownRows([5, 5], 5), [3, 2])
  assert.deepEqual(allocateProtocolBreakdownRows([5, 5], 4), [2, 2])
  assert.deepEqual(allocateProtocolBreakdownRows([5, 5], 3), [1, 1])
  // 3 个协议：K>=5 各展开 1 行；K<=4 紧凑模式不展开明细
  assert.deepEqual(allocateProtocolBreakdownRows([4, 4, 4], 6), [1, 1, 1])
  assert.deepEqual(allocateProtocolBreakdownRows([4, 4, 4], 5), [1, 1, 1])
  assert.deepEqual(allocateProtocolBreakdownRows([4, 4, 4], 4), [0, 0, 0])
  assert.deepEqual(allocateProtocolBreakdownRows([4, 4, 4], 3), [0, 0, 0])
  // 不足时余量顺延给有余量的协议
  assert.deepEqual(allocateProtocolBreakdownRows([6, 1], 6), [5, 1])
  // 4 个及以上协议不展开订阅节点明细
  assert.deepEqual(allocateProtocolBreakdownRows([3, 3, 3, 3], 6), [0, 0, 0, 0])
})

test('INSIGHTGAP: summarizeProbeQualityByNode excludes 100% loss from avgMs and ranks all-timeout first', () => {
  const res = summarizeProbeQualityByNode([
    // Demo A：两个目标，一个 100% 丢包（0ms），一个正常 80ms -> 平均延迟必须为 80ms（不能被 0ms 拉低到 40ms），丢包率 50%
    { node_id: 1, node_name: 'Demo A', avg_ms: 0, loss_pct: 100, has_data: true },
    { node_id: 1, node_name: 'Demo A', avg_ms: 80, loss_pct: 0, has_data: true },
    // Demo B：全部目标 100% 丢包 -> avgMs=null、allTimeout=true，必须排最前
    { node_id: 2, node_name: 'Demo B', avg_ms: 0, loss_pct: 100, has_data: true },
    { node_id: 2, node_name: 'Demo B', avg_ms: 0, loss_pct: 100, has_data: true },
    // Demo C：极高延迟但未全部超时 -> 排在 Demo B 之后
    { node_id: 3, node_name: 'Demo C', avg_ms: 3500, loss_pct: 0, has_data: true },
  ])

  assert.equal(res.length, 3)
  assert.equal(res[0].nodeName, 'Demo B')
  assert.equal(res[0].allTimeout, true)
  assert.equal(res[0].avgMs, null)
  assert.equal(res[0].lossPct, 100)

  assert.equal(res[1].nodeName, 'Demo C')
  assert.equal(res[1].allTimeout, false)
  assert.equal(res[1].avgMs, 3500)

  assert.equal(res[2].nodeName, 'Demo A')
  assert.equal(res[2].allTimeout, false)
  assert.equal(res[2].avgMs, 80)
  assert.equal(res[2].lossPct, 50)
  assert.equal(res[2].successCount, 1)
  assert.equal(res[2].targetCount, 2)
})

test('INSIGHTGAP: summarizeProbeQualityByTarget marks 100% loss as timeout and sorts worst-first', () => {
  const rows = summarizeProbeQualityByTarget([
    { node_id: 1, node_name: 'Demo HK', target_id: 1, target_name: 'Target A', avg_ms: 50, loss_pct: 0, has_data: true },
    { node_id: 1, node_name: 'Demo HK', target_id: 2, target_name: 'Target B', avg_ms: 0, loss_pct: 100, has_data: true },
    { node_id: 1, node_name: 'Demo HK', target_id: 3, target_name: 'Target C', avg_ms: 4000, loss_pct: 10, has_data: true },
  ])

  assert.equal(rows.length, 3)
  assert.equal(rows[0].targetName, 'Target B')
  assert.equal(rows[0].allTimeout, true)
  assert.equal(rows[0].avgMs, null)
  assert.equal(rows[1].targetName, 'Target C')
  assert.equal(rows[1].avgMs, 4000)
  assert.equal(rows[2].targetName, 'Target A')
  assert.equal(rows[2].avgMs, 50)
})
