import test from 'node:test'
import assert from 'node:assert/strict'
import { infrastructureLabel } from '../src/lib/connDisplay.ts'

test('SRCFIX: known sources do not use the visitor renderer', () => {
  assert.equal(infrastructureLabel({ source_kind: 'relay_server', source_name: 'Demo HK' }), '中转服务器 Demo HK')
  assert.equal(infrastructureLabel({ source_kind: 'ext_entry', source_name: 'Demo GZ' }), '外部入口 Demo GZ')
  assert.equal(infrastructureLabel({ source_kind: 'visitor' }), '')
  assert.equal(infrastructureLabel({}), '')
  assert.ok(infrastructureLabel({ source_kind: 'unknown' }))
})
