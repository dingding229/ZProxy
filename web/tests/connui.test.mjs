import assert from 'node:assert/strict'
import test from 'node:test'
import { disconnectRows, forwardHint, pathLabel, recentTargets } from '../src/lib/connDisplay.ts'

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
