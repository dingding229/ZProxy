import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import {
  aggregateProtocolShares,
  computeBalancedRankLimit,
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
  assert.match(layout, /pathname === '\/' \|\| pathname === '' \? 'max-w-\[1920px\]' : 'max-w-\[1280px\]'/, 'AppLayout should widen only overview to 1920px and keep 1280px on other pages')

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
