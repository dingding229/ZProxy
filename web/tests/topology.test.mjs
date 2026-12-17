import assert from 'node:assert/strict'
import test from 'node:test'
import {
  aggregateSourcesByRegion,
  computeTopologyColumns,
  estimateLabelPx,
  fitLabelText,
  fmtLatencyMs,
  fmtRelativeTime,
  formatBalance,
  formatMergedEdgeLabel,
  formatSingleLinkLabel,
  getErrorAdvice,
  getLinkStatusLabel,
  getReasonText,
  groupExternalTargetLinks,
  layoutTopologyGraph,
  maskDiagnosticText,
  mergeTopologyLinks,
  resolveMatchedLinkDetail,
  resolveUserEdgeDisplay,
  segIntersectsRect,
} from '../src/lib/topology/graph.ts'

const NOW_SEC = 1765900000

function makeServer(id, name, role = 'relay', depth = 1, online = true) {
  return {
    id,
    name,
    country_code: 'HK',
    address: `203.0.113.${id}`,
    online,
    last_seen: online ? NOW_SEC - 5 : 0,
    agent_version: '1.0.12',
    cpu_percent: 25,
    mem_percent: 40,
    up_bps: 1024 * 1024,
    down_bps: 2 * 1024 * 1024,
    connections: 100,
    role,
    depth,
    alerts: [],
    can_probe: true,
  }
}

function makeLink(id, fromId, toId, overrides = {}) {
  return {
    id,
    kind: 'relay',
    name: `规则 ${id}`,
    enabled: true,
    from: { server_id: fromId, ext_entry_id: null, port: 20001, outbound_name: null },
    to: {
      server_id: toId,
      host: toId != null ? `203.0.113.${toId}` : '198.51.100.200',
      port: 443,
      inbound_id: 1,
      forward_id: null,
    },
    network: 'tcp_udp',
    balance: 'round_robin',
    listen_ip: '0.0.0.0',
    egress_ip: null,
    status: 'ok',
    reason: null,
    reason_text: null,
    latency_ms: 35,
    loss_percent: 0,
    jitter_ms: 1.5,
    metric_source: 'probe',
    up_bps: 512 * 1024,
    down_bps: 1024 * 1024,
    connections: 50,
    checked_at: NOW_SEC - 5,
    targets: [
      {
        addr: `${toId != null ? `203.0.113.${toId}` : '198.51.100.200'}:443`,
        ok: true,
        error: null,
        latency_ms: 35,
        checked_at: NOW_SEC - 5,
      },
    ],
    sub_node_ids: [1],
    user_count: 5,
    ...overrides,
  }
}

test('TOPOLOGY #1: fmtRelativeTime handles Unix second integers and zero/null', () => {
  assert.equal(fmtRelativeTime(0, NOW_SEC), '—')
  assert.equal(fmtRelativeTime(null, NOW_SEC), '—')
  assert.equal(fmtRelativeTime(NOW_SEC - 2, NOW_SEC), '刚刚')
  assert.equal(fmtRelativeTime(NOW_SEC - 12, NOW_SEC), '12 秒前')
  assert.equal(fmtRelativeTime(NOW_SEC - 180, NOW_SEC), '3 分钟前')
  assert.equal(fmtRelativeTime(NOW_SEC - 7200, NOW_SEC), '2 小时前')
  assert.equal(formatBalance('round_robin'), '轮询')
  assert.equal(formatBalance('weighted'), '按权重')
  assert.equal(formatBalance(null), '—')
})

test('TOPOLOGY #5: reason codes and advice align with backend probeErrorChinese and handle unknown codes safely', () => {
  const codes = [
    'source_offline',
    'source_disabled',
    'partial_failure',
    'high_latency',
    'packet_loss',
    'needs_reentry',
    'no_assigned_ports',
    'no_probe',
    'health_stale',
  ]
  for (const c of codes) {
    assert.ok(getReasonText({ reason: c, reason_text: null }).length > 0, `missing reason text for ${c}`)
    assert.ok(getErrorAdvice(c).length > 0, `missing advice for ${c}`)
  }
  assert.equal(getErrorAdvice('no_probe'), '开启转发的健康检查，或添加同一目标的 TCPing。')
  assert.equal(
    getReasonText({ reason: 'ext_no_agent', reason_text: null }),
    '外部服务器没有 Agent，无法检测',
  )
  assert.equal(
    getReasonText({ reason: 'future_backend_code', reason_text: '后端自定义中文原因' }),
    '后端自定义中文原因',
  )
  assert.equal(getErrorAdvice('unknown_err_code'), '')
  assert.equal(getErrorAdvice('constructor'), '')
})

test('TOPOLOGY #7 & #8: direct landing with only ext_entry and server with only external-target forward render as cards', () => {
  const servers = [
    makeServer(1, 'Demo GZ 入口 1', 'entry', 0),
    makeServer(2, 'Demo HK 落地 1', 'landing', 1),
    makeServer(3, 'Demo KR 外部直连', 'landing', 1),
    makeServer(4, 'Demo TW 外转服务器', 'entry', 0),
    makeServer(5, 'Demo SG 纯独立', 'standalone', 0),
  ]
  const allLinks = [
    makeLink('fwd:1', 1, 2),
    makeLink('fwd:9', 4, null, { kind: 'forward', name: '转发到第三方' }),
  ]
  const extEntries = [
    { id: 2, name: '外部入口 KR', host: '203.0.113.6', port: 30002, target_server_id: 3, target_link_id: null, target_port: 50004 },
  ]
  const edges = mergeTopologyLinks(allLinks)
  const extTargetLinks = groupExternalTargetLinks(allLinks)
  assert.equal(extTargetLinks.get(4)?.length, 1)

  const { columns, standaloneServers } = computeTopologyColumns(servers, edges, {
    allLinks,
    extEntries,
    extTargetLinksByServer: extTargetLinks,
  })
  const canvasIds = columns.flatMap((c) => c.servers.map((s) => s.id)).sort((a, b) => a - b)
  assert.deepEqual(canvasIds, [1, 2, 3, 4])
  assert.deepEqual(
    standaloneServers.map((s) => s.id),
    [5],
  )
})

test('TOPOLOGY #9: filtering, tracing, and edge folding never misclassify linked servers as standalone', () => {
  const servers = [
    makeServer(1, 'Demo GZ 入口 1', 'entry', 0),
    makeServer(2, 'Demo HK 中转 1', 'relay', 1),
    makeServer(3, 'Demo US 落地 1', 'landing', 2),
    makeServer(4, 'Demo SH 入口 2', 'entry', 0),
    makeServer(5, 'Demo SG 落地 2', 'landing', 1),
  ]
  const allLinks = [
    makeLink('fwd:1', 1, 2),
    makeLink('out:1', 2, 3),
    makeLink('fwd:2', 4, 5),
  ]
  // Simulate folding or filtering leaving only fwd:1 -> out:1 visible
  const visibleEdges = mergeTopologyLinks([allLinks[0], allLinks[1]])

  const folded = computeTopologyColumns(servers, visibleEdges, { allLinks, hasFilter: false })
  assert.deepEqual(folded.standaloneServers, [])

  const filtered = computeTopologyColumns(servers, visibleEdges, { allLinks, hasFilter: true })
  assert.deepEqual(filtered.standaloneServers, [])
})

test('TOPOLOGY #10: degraded uses specific reason labels on single link and 质量下降 on merged; ok without latency shows 正常', () => {
  assert.equal(getLinkStatusLabel('degraded', 'high_latency'), '延迟高')
  assert.equal(getLinkStatusLabel('degraded', 'packet_loss'), '丢包')
  assert.equal(getLinkStatusLabel('degraded', 'partial_failure'), '部分故障')
  assert.equal(getLinkStatusLabel('degraded', null), '质量下降')

  const partialDeg = mergeTopologyLinks([
    makeLink('fwd:1', 1, 2, { status: 'degraded', reason: 'packet_loss', latency_ms: 80, loss_percent: 2.0 }),
    makeLink('fwd:2', 1, 2, { status: 'ok', latency_ms: 25 }),
  ])
  assert.equal(formatMergedEdgeLabel(partialDeg[0]), '2 条规则 · 1 条质量下降')

  const okNoLat = mergeTopologyLinks([
    makeLink('fwd:3', 1, 2, { status: 'ok', latency_ms: null }),
    makeLink('fwd:4', 1, 2, { status: 'ok', latency_ms: null }),
  ])
  assert.equal(formatMergedEdgeLabel(okNoLat[0]), '2 条规则 · 正常')
})

test('TOPOLOGY #13: aggregateSourcesByRegion groups unsplit multi-region users into 多个地区（无法拆分）and conserves totals', () => {
  const users = [
    {
      user_id: 1,
      username: 'demo-user-01',
      connections: 100,
      bps: 5000 * 1024,
      via: 'relay',
      sources: [
        { ip: '203.0.113.81', country_code: 'CN', region: '中国广东', isp: '中国电信', connections: null, bps: null, first_start: null, last_seen_at: NOW_SEC - 8, kind: 'recent', sub_node_ids: [1] },
        { ip: '203.0.113.82', country_code: 'CN', region: '中国上海', isp: '中国移动', connections: null, bps: null, first_start: null, last_seen_at: NOW_SEC - 12, kind: 'recent', sub_node_ids: [1] },
      ],
      routes: [{ first_server_id: 1, landing_server_id: 2, link_ids: ['fwd:1'], ambiguous: false, connections: 100, bps: 5000 * 1024 }],
    },
    {
      user_id: 2,
      username: 'demo-user-02',
      connections: 60,
      bps: 3000 * 1024,
      via: 'relay',
      sources: [
        { ip: '203.0.113.83', country_code: 'CN', region: '中国广东', isp: '中国电信', connections: null, bps: null, first_start: null, last_seen_at: NOW_SEC - 5, kind: 'recent', sub_node_ids: [2] },
        { ip: '203.0.113.84', country_code: 'CN', region: '中国广东', isp: '中国联通', connections: null, bps: null, first_start: null, last_seen_at: NOW_SEC - 9, kind: 'recent', sub_node_ids: [2] },
      ],
      routes: [{ first_server_id: 1, landing_server_id: 2, link_ids: ['fwd:2'], ambiguous: false, connections: 60, bps: 3000 * 1024 }],
    },
  ]

  const regions = aggregateSourcesByRegion(users)
  assert.equal(
    regions.reduce((a, r) => a + r.connections, 0),
    160,
  )
  assert.equal(
    regions.reduce((a, r) => a + (r.bps ?? 0), 0),
    8000 * 1024,
  )
  assert.ok(regions.some((r) => r.regionLabel === '多个地区（无法拆分）' && r.connections === 100))
  assert.ok(regions.some((r) => r.regionLabel === '中国广东' && r.connections === 60))
})

test('TOPOLOGY #16: fitLabelText never splits numbers in the middle and drops secondary segments cleanly', () => {
  const txt = ':20012 · 168ms · 1.4%丢包'
  const fitted = fitLabelText(txt, 120, true)
  assert.ok(!fitted.includes('1…s'), `must never split numbers: "${fitted}"`)
  assert.equal(fitted, ':20012 · 168ms')
  assert.ok(estimateLabelPx(fitted, true) <= 120.5)

  const longOut = '出站：Demo TW 中转 12 超长名称测试 · 上游服务器离线'
  const fittedOut = fitLabelText(longOut, 150, true)
  assert.ok(fittedOut.endsWith('· 上游服务器离线'), `must preserve tail reason: "${fittedOut}"`)
  assert.ok(estimateLabelPx(fittedOut, true) <= 150.5)
})

test('TOPOLOGY: computeTopologyColumns handles cycles and layoutTopologyGraph has zero overlaps', () => {
  const servers = [
    makeServer(10, 'Demo A', 'relay', 0),
    makeServer(11, 'Demo B', 'relay', 1),
    makeServer(12, 'Demo C', 'relay', 2),
  ]
  const links = [
    makeLink('fwd:10', 10, 11),
    makeLink('fwd:11', 11, 12),
    makeLink('fwd:12', 12, 10),
  ]
  const edges = mergeTopologyLinks(links)
  const { columns } = computeTopologyColumns(servers, edges, { allLinks: links })
  assert.deepEqual(
    columns.flatMap((c) => c.servers.map((s) => s.id)).sort((a, b) => a - b),
    [10, 11, 12],
  )

  const layout = layoutTopologyGraph(columns, edges, new Map(), new Map(), new Map())
  const cards = [...layout.nodeRects.values()]
  for (let i = 0; i < cards.length; i++) {
    for (let j = i + 1; j < cards.length; j++) {
      const a = cards[i]
      const b = cards[j]
      const overlap = a.x < b.x + b.w - 0.5 && a.x + a.w > b.x + 0.5 && a.y < b.y + b.h - 0.5 && a.y + a.h > b.y + 0.5
      assert.equal(overlap, false)
    }
  }
  assert.equal(segIntersectsRect(0, 0, 10, 10, { x: 20, y: 20, w: 10, h: 10 }), false)
})

test('TOPOLOGY: resolveUserEdgeDisplay and maskDiagnosticText', () => {
  const servers = [makeServer(1, 'Demo GZ 入口 1', 'entry', 0), makeServer(2, 'Demo HK 中转 1', 'landing', 1)]
  const links = [
    makeLink('fwd:1', 1, 2, { status: 'down', reason: 'refused', reason_text: '目标拒绝连接', latency_ms: null }),
    makeLink('fwd:2', 1, 2, { from: { server_id: 1, ext_entry_id: null, port: 20002, outbound_name: null }, status: 'ok', latency_ms: 26 }),
  ]
  const edges = mergeTopologyLinks(links)
  const { columns } = computeTopologyColumns(servers, edges, { allLinks: links })
  const layout = layoutTopologyGraph(columns, edges, new Map(), new Map(), new Map())
  const eg = layout.edgeGeoms[0]

  const uSpecific = {
    user_id: 2,
    username: 'demo-user-02',
    connections: 50,
    bps: 1024 * 1024,
    via: 'relay',
    sources: [],
    routes: [{ first_server_id: 1, landing_server_id: 2, link_ids: ['fwd:2'], ambiguous: false, connections: 50, bps: 1024 * 1024 }],
  }
  const resSpecific = resolveUserEdgeDisplay(eg, uSpecific, layout.gutter)
  assert.equal(resSpecific.status, 'ok')
  assert.ok(resSpecific.labelBox.fullText.includes(':20002'))

  const uAmbig = {
    user_id: 1,
    username: 'demo-user-01',
    connections: 80,
    bps: 2048 * 1024,
    via: 'relay',
    sources: [],
    routes: [{ first_server_id: 1, landing_server_id: 2, link_ids: [], ambiguous: true, connections: 80, bps: 2048 * 1024 }],
  }
  assert.equal(resolveUserEdgeDisplay(eg, uAmbig, layout.gutter).isUserRelated, false)

  const masked = maskDiagnosticText('用户 demo-user-01 来自 203.0.113.81 和 2001:db8:abcd::1', true, ['demo-user-01'])
  assert.ok(!masked.includes('203.0.113.81'))
  assert.ok(!masked.includes('2001:db8:abcd::1'))
  assert.ok(!masked.includes('demo-user-01'))
  assert.equal(
    formatSingleLinkLabel(
      makeLink('out:5:3', 1, 2, {
        kind: 'chain_outbound',
        from: { server_id: 1, ext_entry_id: null, port: null, outbound_name: '美国落地' },
        latency_ms: 68,
      }),
    ),
    '出站：美国落地 · 68ms',
  )
})

test('resolveMatchedLinkDetail prevents stale keepPreviousData from leaking across links', () => {
  const prevDetail = {
    collected_at: 1765900000,
    partial_nodes: [],
    link: makeLink('fwd:1', 1, 2),
    sibling_links: [makeLink('fwd:2', 1, 2)],
    probe_series: { '1h': [{ ts: 1, avg_ms: 20, loss_pct: 0, sent: 4, lost: 0 }], '24h': [] },
    connections: [{ id: 'c1', node_id: 1, inbound_tag: 'fwd-1', user_id: 1, username: 'alice', network: 'tcp', source: '203.0.113.1:1000', dest: '198.51.100.1:443', up: 100, down: 200, up_bps: 10, down_bps: 20, start: 1765900000 }],
    sub_nodes: [{ id: 10, name: 'Demo SubNode A', kind: 'relay', visible: true }],
    users: [{ user_id: 1, username: 'alice' }],
  }
  assert.equal(resolveMatchedLinkDetail(prevDetail, 'fwd:1'), prevDetail)
  assert.equal(resolveMatchedLinkDetail(prevDetail, 'fwd:9'), null)
  assert.equal(resolveMatchedLinkDetail(prevDetail, null), null)
  assert.equal(resolveMatchedLinkDetail(undefined, 'fwd:1'), null)
})

test('fmtLatencyMs formats sub-millisecond latencies as <1ms and null as —', () => {
  assert.equal(fmtLatencyMs(null), '—')
  assert.equal(fmtLatencyMs(undefined), '—')
  assert.equal(fmtLatencyMs(0), '<1ms')
  assert.equal(fmtLatencyMs(0.35), '<1ms')
  assert.equal(fmtLatencyMs(0.35, true), '<1 ms')
  assert.equal(fmtLatencyMs(0.99), '<1ms')
  assert.equal(fmtLatencyMs(1), '1ms')
  assert.equal(fmtLatencyMs(1.4, true), '1 ms')
  assert.equal(fmtLatencyMs(44.6), '45ms')
  assert.equal(
    formatSingleLinkLabel(makeLink('fwd:1', 1, 2, { status: 'ok', latency_ms: 0.25, up_bps: null, down_bps: null })),
    ':20001 · <1ms',
  )
})

const densePairs = [[1, 14], [1, 10], [2, 13], [2, 16], [3, 8], [4, 9], [4, 14],
  [5, 11], [5, 15], [6, 10], [6, 13], [7, 9], [8, 12], [8, 15]]

function lanes(pairs, landing, reverse = false, changed = false) {
  const servers = [...new Set(pairs.flat())].map(id => makeServer(id, `Demo HK ${id}`, id >= landing ? 'landing' : 'relay'))
  const links = pairs.map(([a, b], i) => makeLink(`relay:${i}`, a, b, changed ? {
    status: i % 2 ? 'down' : 'degraded', latency_ms: 999, up_bps: 0, down_bps: 1,
  } : {}))
  if (reverse) {
    links.reverse()
    servers.reverse()
  }
  const edges = mergeTopologyLinks(links)
  const { columns } = computeTopologyColumns(servers, edges)
  const alerts = changed ? new Map(servers.map(s => [s.id, 1])) : new Map()
  return layoutTopologyGraph(columns, edges, new Map(), alerts, new Map())
}

function verifyLanes(layout) {
  const cards = [...layout.nodeRects.values()]
  const labels = layout.edgeGeoms.map(e => e.labelBox)
  const boxes = [...cards, ...labels]
  for (const [i, a] of boxes.entries()) {
    for (const b of boxes.slice(i + 1)) {
      assert.ok(a.x + a.w <= b.x || b.x + b.w <= a.x || a.y + a.h + 6 <= b.y || b.y + b.h + 6 <= a.y,
        `boxes overlap: ${a.x},${a.y} and ${b.x},${b.y}`)
    }
  }
  const bottom = Math.max(...boxes.map(r => r.y + r.h))
  const ports = new Set()
  for (const { edge, curves, labelBox } of layout.edgeGeoms) {
    const blocked = boxes.filter(r => r !== labelBox && r.serverId !== edge.fromServerId && r.serverId !== edge.toServerId)
    for (const p of [curves[0][0], curves.at(-1)[3]]) {
      assert.ok(!ports.has(`${p.x},${p.y}`), `shared port ${edge.key}`)
      ports.add(`${p.x},${p.y}`)
    }
    for (const [j, [a, b, c, d]] of curves.entries()) {
      if (j) assert.deepEqual(curves[j - 1][3], a)
      assert.equal(a.y, b.y)
      assert.equal(c.y, d.y)
      for (let i = 0; i <= 80; i++) {
        const t = i / 80, u = 1 - t
        const at = k => u ** 3 * a[k] + 3 * t * u ** 2 * b[k] + 3 * t ** 2 * u * c[k] + t ** 3 * d[k]
        const x = at('x'), y = at('y')
        assert.ok(y <= bottom + 1e-6, `bottom bus ${edge.key}`)
        assert.ok(!blocked.some(r => x > r.x && x < r.x + r.w && y > r.y && y < r.y + r.h),
          `${edge.key} intersects another box at ${x},${y}`)
      }
    }
  }
}

function positions(layout) {
  return {
    cards: [...layout.nodeRects.values()].map(r => [r.serverId, r.x, r.y]),
    lines: layout.edgeGeoms.map(e => [e.edge.key, e.curves, e.labelBox.x, e.labelBox.y, e.labelBox.w]),
    bounds: layout.bounds,
  }
}

test('TOPOLANE: dense mixed tier, stable geometry and no more crossings than ID order', () => {
  const layout = lanes(densePairs, 9)
  assert.deepEqual(layout.columns.map(c => c.servers.length), [7, 1, 8])
  assert.equal(layout.columns[1].title, '中转服务器 / 线路')
  assert.equal(layout.edgeGeoms.length, 14)
  verifyLanes(layout)
  assert.deepEqual(positions(lanes(densePairs, 9, true)), positions(layout))
  assert.deepEqual(positions(lanes(densePairs, 9, false, true)), positions(layout))
  const spans = [[], []], original = [[], []]
  for (const e of layout.edgeGeoms) {
    const { fromServerId: a, toServerId: b } = e.edge
    const y = id => layout.nodeRects.get(id).cy
    const mid = e.labelBox.y + 12
    const raw = e.isSkip ? 1 + layout.edgeGeoms.indexOf(e) : 0
    if (a !== 8) {
      spans[0].push([y(a), e.isSkip ? mid : y(8)])
      original[0].push([a, raw])
    }
    if (b !== 8) {
      spans[1].push([e.isSkip ? mid : y(8), y(b)])
      original[1].push([raw, b])
    }
  }
  const count = gaps => gaps.reduce((n, gap) => n + gap.reduce((m, [a, b], i) =>
    m + gap.slice(i + 1).filter(([c, d]) => (c - a) * (d - b) < 0).length, 0), 0)
  assert.ok(count(spans) <= count(original))
  assert.equal(count(spans), 0)
})

test('TOPOLANE: two columns, four tiers, feedback, self-loop and a single link', () => {
  const two = lanes([[1, 4], [1, 5], [2, 5], [2, 6], [3, 4], [3, 6]], 4)
  assert.equal(new Set(two.edgeGeoms.map(e => e.labelBox.x)).size, 1)
  verifyLanes(two)
  const four = lanes([[1, 2], [2, 3], [3, 4], [1, 4], [1, 3], [2, 4]], 4)
  assert.equal(four.columns.length, 4)
  verifyLanes(four)
  const ring = [[1, 2], [2, 3], [3, 1], [2, 2], [2, 1]]
  const cycle = lanes(ring, 4)
  verifyLanes(cycle)
  assert.deepEqual(positions(lanes(ring, 4, true)), positions(cycle))
  verifyLanes(lanes([[1, 2]], 2))
})

test('TOPOLANE: 14 entries, 20 landings and 40 links under 50ms', () => {
  const pairs = Array.from({ length: 40 }, (_, i) => [1 + i % 14, 15 + (i * 7) % 20])
  const start = performance.now()
  const layout = lanes(pairs, 15)
  const elapsed = performance.now() - start
  assert.equal(layout.edgeGeoms.length, 40)
  assert.deepEqual(layout.columns.map(c => c.servers.length), [14, 20])
  console.log(`TOPOLANE layout: ${elapsed.toFixed(2)}ms`)
  assert.ok(elapsed < 50, `layout took ${elapsed}ms`)
  verifyLanes(layout)
})

test('TOPOLANE: only rows with actual content increase card height, including in compact mode', () => {
  const servers = [makeServer(1, 'Demo HK'), makeServer(2, 'Demo JP', 'landing')]
  const edges = mergeTopologyLinks([makeLink('relay:1', 1, 2)])
  const { columns } = computeTopologyColumns(servers, edges)
  const layout = layoutTopologyGraph(columns, edges, new Map([[1, [{}, {}, {}]]]), new Map(), new Map(), {
    compact: true, showSources: true, extTargetLinksByServer: new Map([[1, [makeLink('relay:2', 1, null)]]]),
  })
  assert.equal(layout.nodeRects.get(1).h, 70 + 3 * 25 + 6 + 28)
  assert.equal(layout.nodeRects.get(2).h, 70)
  const hinted = layoutTopologyGraph(columns, edges, new Map(), new Map(), new Map([[1, 1]]), {
    hintServerIds: new Set([2]),
  })
  assert.equal(hinted.nodeRects.get(1).h, 92)
  assert.equal(hinted.nodeRects.get(2).h, 92)
  verifyLanes(layout)
  verifyLanes(hinted)
})
