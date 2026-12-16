import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  computePortRangeCount,
  cycleInboundSort,
  dropInboundById,
  formatBindErrorMessage,
  formatConnUserDisplay,
  hasInboundOrderChanged,
  matchForwardConnTag,
  matchesForwardDetailConn,
  mergeInboundOrderWithFreshList,
  moveInboundByIndex,
  parseInboundSortParams,
  pickDefaultReorderNodeId,
  resolveRandomPortNetwork,
  sortInboundsByName,
  sortInboundsByPort,
  sortInboundsByProtocol,
  sortInboundsForTable,
} from '../src/lib/inboundOrder.ts'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const srcDir = path.resolve(__dirname, '../src')

test('INBSORT-A: resolveRandomPortNetwork 按协议正确选择网络口径', () => {
  assert.equal(resolveRandomPortNetwork('hysteria2'), 'udp')
  assert.equal(resolveRandomPortNetwork('anytls'), 'tcp')
  assert.equal(resolveRandomPortNetwork('snell'), 'tcp+udp')
  assert.equal(resolveRandomPortNetwork('ss2022', { udp: true }), 'tcp+udp')
  assert.equal(resolveRandomPortNetwork('ss2022', { udp: false }), 'tcp')
  assert.equal(resolveRandomPortNetwork('socks5', { udp: true }), 'tcp+udp')
  assert.equal(resolveRandomPortNetwork('socks5', { udp: false }), 'tcp')
  assert.equal(resolveRandomPortNetwork('vless', { udp: true }), 'tcp+udp')
  assert.equal(resolveRandomPortNetwork('vless', { udp: false }), 'tcp')
  assert.equal(resolveRandomPortNetwork('trojan'), 'tcp')
})

test('INBSORT-A: computePortRangeCount 保持当前范围长度并在非法输入时回退默认', () => {
  assert.equal(computePortRangeCount('30000', '30100'), 101)
  assert.equal(computePortRangeCount('20000', '20009'), 10)
  assert.equal(computePortRangeCount('20000', '25000'), 1000)
  assert.equal(computePortRangeCount('', '', 101), 101)
  assert.equal(computePortRangeCount('30100', '30000', 50), 50)
})

test('INBSORT-B: 排序弹窗移动、拖拽、变化检测与刷新合并', () => {
  const list = [
    { id: 1, node_id: 10, name: 'B', tag: 'b', protocol: 'vless', port: 443 },
    { id: 2, node_id: 10, name: 'A', tag: 'a', protocol: 'snell', port: 0, settings: { port_range_start: 20000 } },
    { id: 3, node_id: 10, name: 'C', tag: 'c', protocol: 'anytls', port: 8443 },
  ]

  assert.equal(moveInboundByIndex(list, 0, 0), null)
  assert.equal(moveInboundByIndex(list, -1, 1), null)
  assert.deepEqual(
    moveInboundByIndex(list, 2, 0)?.map((i) => i.id),
    [3, 1, 2],
  )
  assert.deepEqual(
    dropInboundById(list, 1, 3)?.map((i) => i.id),
    [2, 3, 1],
  )
  assert.equal(dropInboundById(list, 1, 999), null)

  assert.equal(hasInboundOrderChanged([1, 2, 3], [1, 2, 3]), false)
  assert.equal(hasInboundOrderChanged([1, 2, 3], [1, 3, 2]), true)
  assert.equal(hasInboundOrderChanged([1, 2], [1, 2, 3]), true)

  const merged = mergeInboundOrderWithFreshList([3, 1], [
    list[0],
    list[1],
    list[2],
  ])
  assert.deepEqual(
    merged.ordered.map((i) => i.id),
    [3, 1, 2],
  )

  assert.deepEqual(
    sortInboundsByName(list).map((i) => i.id),
    [2, 1, 3],
  )
  assert.deepEqual(
    sortInboundsByProtocol(list).map((i) => i.id),
    [3, 2, 1],
  )
  assert.deepEqual(
    sortInboundsByPort(list).map((i) => i.id),
    [1, 3, 2],
  )
})

test('INBSORT-B: pickDefaultReorderNodeId 优先当前筛选节点或首个 >=2 入站节点', () => {
  const nodes = [{ id: 1 }, { id: 2 }, { id: 3 }]
  const inbounds = [
    { node_id: 1 },
    { node_id: 2 },
    { node_id: 2 },
  ]
  assert.equal(pickDefaultReorderNodeId(nodes, inbounds, '3'), 3)
  assert.equal(pickDefaultReorderNodeId(nodes, inbounds, 'all'), 2)
  assert.equal(pickDefaultReorderNodeId(nodes, [{ node_id: 1 }], 'all'), 1)
  assert.equal(pickDefaultReorderNodeId(nodes, [], 'all'), 1)
})

test('INBSORT-B: 列头三态循环、URL 解析与临时排序', () => {
  assert.deepEqual(parseInboundSortParams('port', 'desc'), { sortBy: 'port', sortDir: 'desc' })
  assert.deepEqual(parseInboundSortParams('invalid', 'asc'), { sortBy: '', sortDir: '' })

  let st = cycleInboundSort('', '', 'port')
  assert.deepEqual(st, { sortBy: 'port', sortDir: 'asc' })
  st = cycleInboundSort(st.sortBy, st.sortDir, 'port')
  assert.deepEqual(st, { sortBy: 'port', sortDir: 'desc' })
  st = cycleInboundSort(st.sortBy, st.sortDir, 'port')
  assert.deepEqual(st, { sortBy: '', sortDir: '' })

  st = cycleInboundSort('port', 'desc', 'name')
  assert.deepEqual(st, { sortBy: 'name', sortDir: 'asc' })

  const items = [
    { id: 1, node_id: 1, nodeName: 'Demo JP', name: 'Demo JP | VLESS', tag: 'jp-1', protocol: 'vless', port: 12000, access_log: false, enabled: true },
    { id: 2, node_id: 2, nodeName: 'Demo HK', name: 'Demo HK | Snell', tag: 'hk-1', protocol: 'snell', port: 0, settings: { port_range_start: 20000 }, access_log: true, enabled: false },
    { id: 3, node_id: 1, nodeName: 'Demo JP', name: 'Demo JP | AnyTLS', tag: 'jp-2', protocol: 'anytls', port: 10500, access_log: true, enabled: true },
  ]

  assert.deepEqual(
    sortInboundsForTable(items, 'port', 'asc').map((i) => i.id),
    [3, 1, 2],
  )
  assert.deepEqual(
    sortInboundsForTable(items, 'port', 'desc').map((i) => i.id),
    [2, 1, 3],
  )
  assert.deepEqual(
    sortInboundsForTable(items, 'protocol', 'asc').map((i) => i.id),
    [3, 2, 1],
  )
  assert.deepEqual(
    sortInboundsForTable(items, 'access_log', 'desc').map((i) => i.id),
    [2, 3, 1],
  )
  assert.deepEqual(
    sortInboundsForTable(items, '', '').map((i) => i.id),
    [1, 2, 3],
  )
})

test('INBSORT-C: 界面列表与详情不再在日常视图展示内部标识 Tag', () => {
  const tableSrc = fs.readFileSync(path.join(srcDir, 'pages/inbounds/InboundsTable.tsx'), 'utf8')
  assert.doesNotMatch(tableSrc, /title=\{`\$\{displayName\}（\$\{ib\.tag\}）`\}/)
  assert.doesNotMatch(tableSrc, /\{ib\.tag\}/)

  const nodeInbSrc = fs.readFileSync(path.join(srcDir, 'components/nodes/NodeInboundsTab.tsx'), 'utf8')
  assert.doesNotMatch(nodeInbSrc, /\{ib\.tag\}/)
  assert.doesNotMatch(nodeInbSrc, /（\$\{ib\.tag\}）/)

  const nodeOvSrc = fs.readFileSync(path.join(srcDir, 'components/nodes/NodeOverviewTab.tsx'), 'utf8')
  assert.doesNotMatch(nodeOvSrc, /\{ib\.tag\}/)

  const trafficSrc = fs.readFileSync(path.join(srcDir, 'pages/traffic/TrafficUsersInboundsTabs.tsx'), 'utf8')
  assert.doesNotMatch(trafficSrc, /（\$\{ib\.inbound_tag\}）/)

  const formSrc = fs.readFileSync(path.join(srcDir, 'components/inbounds/InboundFormDialog.tsx'), 'utf8')
  assert.match(formSrc, /创建时生成，用于关联统计与日志，不随端口变化/)
  assert.match(formSrc, /if \(!open \|\| isEdit \|\| tagTouchedRef\.current\) return/)

  const detailSrc = fs.readFileSync(path.join(srcDir, 'pages/InboundDetailPage.tsx'), 'utf8')
  assert.match(detailSrc, /内部标识：\{ib\.tag\}/)
})

test('INBSORT-D: formatBindErrorMessage 翻译 address already in use 并保留原文', () => {
  const r1 = formatBindErrorMessage('listen tcp [::]:443: bind: address already in use')
  assert.equal(r1.translated, true)
  assert.equal(r1.friendly, '端口 443 已被服务器上的其他程序占用')
  assert.equal(r1.raw, 'listen tcp [::]:443: bind: address already in use')

  const r2 = formatBindErrorMessage('bind: address already in use', 18443)
  assert.equal(r2.translated, true)
  assert.equal(r2.friendly, '端口 18443 已被服务器上的其他程序占用')

  const r3 = formatBindErrorMessage('connection refused', 443)
  assert.equal(r3.translated, false)
  assert.equal(r3.friendly, 'connection refused')

  const fwdFieldsSrc = fs.readFileSync(
    path.join(srcDir, 'components/forwards/ForwardRelayCommonFields.tsx'),
    'utf8',
  )
  assert.match(fwdFieldsSrc, /useLivePortCheck/)
  assert.match(fwdFieldsSrc, /随机生成可用端口/)
})

test('INBSORT-E: 转发连接标签解析、用户显示与详情匹配', () => {
  assert.deepEqual(matchForwardConnTag('fwd-12'), { forwardId: 12, offset: null })
  assert.deepEqual(matchForwardConnTag('fwd-12-3'), { forwardId: 12, offset: 3 })
  assert.equal(matchForwardConnTag('fwd-abc'), null)
  assert.equal(matchForwardConnTag('demo-vless-443'), null)

  const users = new Map([[7, 'alice']])
  assert.equal(formatConnUserDisplay({ user_id: 0, is_forward: true, resolved_user_id: 7 }, users), 'alice')
  assert.equal(formatConnUserDisplay({ user_id: 0, is_forward: true, resolved_user_id: 0 }, users), '转发流量')
  assert.equal(formatConnUserDisplay({ user_id: 0, is_forward: false }, users), '转发流量')
  assert.equal(formatConnUserDisplay({ user_id: 7, is_forward: false }, users), 'alice')

  assert.equal(matchesForwardDetailConn({ inbound_tag: 'fwd-5-2', forward_id: 5 }, { id: 5, tag: 'fwd-5' }), true)
  assert.equal(matchesForwardDetailConn({ inbound_tag: 'fwd-5-2' }, { id: 5, tag: 'fwd-5' }), true)
  assert.equal(matchesForwardDetailConn({ inbound_tag: 'fwd-50-2' }, { id: 5, tag: 'fwd-5' }), false)
})
