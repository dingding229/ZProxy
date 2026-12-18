import test from 'node:test'
import assert from 'node:assert/strict'
import { rawSessionCount } from '../src/lib/nodeStatus.ts'
import { sessionCountBeforeMerge } from '../src/lib/connDisplay.ts'

test('PRODFIX: heartbeat counts online sessions; connection rows count their own hidden hops', () => {
  assert.equal(rawSessionCount([
    { online: true, status: { proxy_conns: 3 } }, { online: true, status: { proxy_conns: 7 } },
    { online: false, status: { proxy_conns: 99 } }, { online: true },
  ]), 10)
  const rows = [{ via: [{}, {}] }, {}, { is_forward: true }]
  assert.equal(sessionCountBeforeMerge(rows), 5)
  assert.equal(sessionCountBeforeMerge(rows.filter(c => !c.is_forward)), 4)
})
