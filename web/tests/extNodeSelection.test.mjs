import test from 'node:test'
import assert from 'node:assert/strict'
import { splitExtNodes, toggleExtSelection } from '../src/lib/extNodeSelection.ts'

test('EXTNODE: selection excludes removed and skipped rows even for identical names', () => {
  const { active, removed, eligible } = splitExtNodes([
    { name: 'Demo HK', key: 'a' }, { name: 'Demo HK', key: 'b', removed: true },
    { name: 'Demo IX', key: 'c', skipped_reason: 'unsupported' }, { name: 'Demo GZ' },
  ])
  assert.equal(active.length, 3)
  assert.equal(removed[0].key, 'b')
  assert.deepEqual(eligible, ['a'])
})

test('EXTNODE: filtered select all retains other selections; restore returns to active list', () => {
  const selected = toggleExtSelection(['a'], ['b', 'c', 'b'], true)
  assert.deepEqual(selected, ['a', 'b', 'c'])
  assert.deepEqual(toggleExtSelection(selected, ['b', 'c'], false), ['a'])
  assert.deepEqual(splitExtNodes([{ key: 'a', removed: true }]).eligible, [])
  assert.deepEqual(splitExtNodes([{ key: 'a', removed: false }]).eligible, ['a'])
})
