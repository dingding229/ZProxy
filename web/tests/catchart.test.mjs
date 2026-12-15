import assert from 'node:assert/strict'
import test from 'node:test'
import {
  DEFAULT_CATEGORY_BAR_LIMIT,
  prepareCategoryBarData,
  resolveInboundCategoryLabel,
} from '../src/components/charts/category-bar-utils.ts'
import {
  clampTooltipLeft,
  estimateLabelWidthPx,
  selectXAxisTicks,
} from '../src/components/charts/chart-math.ts'

test('CATCHART: prepareCategoryBarData sorts descending, computes percentages, and handles zero values', () => {
  const res = prepareCategoryBarData([
    { key: 'a', label: 'demo-zero', up: 0, down: 0 },
    { key: 'b', label: 'demo-small', up: 100, down: 200 },
    { key: 'c', label: 'demo-large', up: 300, down: 400 },
  ])

  assert.equal(res.grandTotal, 1000)
  assert.equal(res.maxTotal, 700)
  assert.equal(res.hiddenCount, 0)
  assert.deepEqual(
    res.rows.map((r) => [r.key, r.total, Number(r.percent.toFixed(1))]),
    [
      ['c', 700, 70],
      ['b', 300, 30],
      ['a', 0, 0],
    ],
  )
})

test('CATCHART: prepareCategoryBarData merges tail beyond limit into 其他 N 项 and expands cleanly', () => {
  assert.equal(DEFAULT_CATEGORY_BAR_LIMIT, 10)
  const items = Array.from({ length: 13 }, (_, i) => ({
    key: `k-${i + 1}`,
    label: `demo-item-${String(i + 1).padStart(2, '0')}`,
    up: (i + 1) * 10,
    down: (i + 1) * 20,
  }))

  const collapsed = prepareCategoryBarData(items)
  assert.equal(collapsed.rows.length, 11)
  assert.equal(collapsed.hiddenCount, 3)
  assert.equal(collapsed.rows[0].key, 'k-13')
  assert.equal(collapsed.rows[10].key, '__others__')
  assert.equal(collapsed.rows[10].isOthers, true)
  assert.equal(collapsed.rows[10].label, '其他 3 项')
  // Tail is k-3 (90), k-2 (60), k-1 (30) -> total 180
  assert.equal(collapsed.rows[10].total, 180)
  const pctSum = collapsed.rows.reduce((acc, r) => acc + r.percent, 0)
  assert.ok(Math.abs(pctSum - 100) < 0.01, `expected percentages to sum to 100, got ${pctSum}`)

  const expanded = prepareCategoryBarData(items, { expanded: true })
  assert.equal(expanded.rows.length, 13)
  assert.equal(expanded.hiddenCount, 0)
  assert.equal(expanded.rows.some((r) => r.isOthers), false)
})

test('CATCHART: resolveInboundCategoryLabel prefers display name + node sublabel and falls back to tag', () => {
  const byId = new Map([
    [1, { name: '东京主线 AnyTLS', tag: 'demo-anytls-443', node_name: 'demo-tokyo-01' }],
    [2, { name: '东京主线 AnyTLS', tag: 'demo-anytls-8443', node_name: 'demo-osaka-02' }],
    [3, { name: '', tag: 'demo-vless-443', node_name: 'demo-sg-01' }],
  ])

  assert.deepEqual(resolveInboundCategoryLabel('1', 'demo-tokyo-01/demo-anytls-443', byId), {
    label: '东京主线 AnyTLS',
    sublabel: 'demo-tokyo-01',
  })
  assert.deepEqual(resolveInboundCategoryLabel('2', 'demo-osaka-02/demo-anytls-8443', byId), {
    label: '东京主线 AnyTLS',
    sublabel: 'demo-osaka-02',
  })
  // Empty display name falls back to tag
  assert.deepEqual(resolveInboundCategoryLabel('3', 'demo-sg-01/demo-vless-443', byId), {
    label: 'demo-vless-443',
    sublabel: 'demo-sg-01',
  })
  // Missing inbound ID falls back cleanly to raw label parts
  assert.deepEqual(resolveInboundCategoryLabel('999', 'demo-hk-01/demo-old-tag-443', byId), {
    label: 'demo-old-tag-443',
    sublabel: 'demo-hk-01',
  })
})

test('CATCHART: clampTooltipLeft keeps tooltip within [pad, containerWidth - pad] on all edges', () => {
  // Normal right-side placement
  assert.equal(clampTooltipLeft(100, 600, 200, 8), 112)

  // Near right edge: flips left and stays <= containerWidth - width - 8
  const rightEdge = clampTooltipLeft(560, 600, 260, 8)
  assert.ok(rightEdge >= 8, `expected >= 8, got ${rightEdge}`)
  assert.ok(rightEdge + 260 <= 600 - 8, `expected right edge <= 592, got ${rightEdge + 260}`)

  // Near left edge with wide tooltip that cannot fit on right: flips left and clamps to 8
  const leftEdge = clampTooltipLeft(10, 320, 300, 8)
  assert.equal(leftEdge, 8)
  assert.ok(leftEdge + 300 <= 320 - 8)

  // Oversized tooltip wider than container - 16 clamps left to 8
  assert.equal(clampTooltipLeft(200, 300, 420, 8), 8)
})

test('CATCHART: selectXAxisTicks thins labels using real estimated label widths without overlap', () => {
  const labels = [
    'demo-long-category-alpha-01',
    'demo-long-category-beta-02',
    'demo-long-category-gamma-03',
    'demo-long-category-delta-04',
  ]
  const positions = [80, 180, 280, 380]

  const ticks = selectXAxisTicks(labels, positions, 56, { paddingPx: 12, fontSizePx: 11 })
  // Each label is ~200px wide, so adjacent ticks at 100px spacing must be thinned
  for (let i = 1; i < ticks.length; i += 1) {
    const prev = ticks[i - 1]
    const cur = ticks[i]
    const prevRight =
      prev.index === 0
        ? prev.x + estimateLabelWidthPx(prev.label, 11)
        : prev.x + estimateLabelWidthPx(prev.label, 11) / 2
    const curLeft =
      cur.index === labels.length - 1
        ? cur.x - estimateLabelWidthPx(cur.label, 11)
        : cur.x - estimateLabelWidthPx(cur.label, 11) / 2
    assert.ok(
      curLeft - prevRight >= 12 - 0.5,
      `labels "${prev.label}" and "${cur.label}" overlap: prevRight=${prevRight}, curLeft=${curLeft}`,
    )
  }

  // CJK labels also get wider estimated width than ASCII of same character count
  assert.ok(estimateLabelWidthPx('东京一号节点', 11) > estimateLabelWidthPx('tokyo1', 11))
})
