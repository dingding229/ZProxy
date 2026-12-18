import assert from 'node:assert/strict'
import test from 'node:test'
import { disconnectRows, forwardHint, liveTargetSummary, pathLabel, recentTargets } from '../src/lib/connDisplay.ts'

test('merged rows group all hops per server and preserve partially failed selections', async () => {
  const via = [{ node_id: 1, id: 'a', node_name: 'Demo GZ' }, { node_id: 2, id: 'b', node_name: 'Demo IX' }]
  const row = { node_id: 3, id: 'a', via }
  const other = { node_id: 1, id: 'c' }
  assert.equal(pathLabel(row), '经 Demo GZ → Demo IX')
  assert.equal(forwardHint({}), '升级服务器 Agent 后可合并显示')
  const calls = []
  const result = await disconnectRows([row, other], async (id, ids) => {
    calls.push([id, ids])
    if (id === 2) throw Error('offline')
  })
  assert.deepEqual(calls, [[1, ['a', 'c']], [2, ['b']], [3, ['a']]])
  assert.deepEqual(result.complete, [other])
  assert.deepEqual([...result.failed], [2])
})

test('recent targets are scoped, grouped and sorted before limiting', () => {
  const rows = Array.from({ length: 15 }, (_, time) => ({ time, node_id: 1, inbound: 'demo', destination: `${time}.example.com` }))
  rows.push({ ...rows[0], time: 20 }, { ...rows[1], node_id: 2, time: 21 }, { ...rows[2], inbound: 'other', time: 22 })
  const result = recentTargets(rows, 1, 'demo')
  assert.equal(result.length, 10)
  assert.deepEqual(result[0], { target: '0.example.com', last: 20, count: 2 })
  assert.equal(result[1].last, 14)
  assert.deepEqual(recentTargets(rows, 3, 'demo'), [])
})


test('Snell live target scope is explicit and shared rows never expose a concrete destination', () => {
  const target = { destination: '192.0.2.10:443', domain: 'example.com' }
  const conn = { user_id: 7, inbound_tag: 'demo', targets: [target, { destination: '203.0.113.2:443' }] }
  const single = liveTargetSummary({ ...conn, target_scope: 'conn' }, 2)
  assert.equal(single.label, 'example.com')
  assert.equal(single.extra, 1)
  assert.equal(liveTargetSummary({ target_scope: 'conn', targets: conn.targets.slice(1) }, 2).label, '203.0.113.2:443')
  const groups = [{ node_id: 2, user_id: 7, inbound_tag: 'demo', targets: [target] }]
  const shared = { ...conn, target_scope: 'user' }
  assert.equal(liveTargetSummary(shared, 2, groups).label, '该用户当前目标 1 个')
  assert.equal(liveTargetSummary(shared, 3, groups).label, '无活动目标')
  assert.equal(liveTargetSummary({ ...shared, user_id: 8 }, 2, groups).items.length, 0)
  assert.equal(liveTargetSummary({ ...shared, inbound_tag: 'other' }, 2, groups).items.length, 0)
  assert.equal(liveTargetSummary({ target_scope: 'conn', targets_truncated: true }, 2).label, '目标采集不完整')
  assert.match(liveTargetSummary(conn, 2, groups).label, /升级服务器 Agent/)
})
