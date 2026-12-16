import assert from 'node:assert/strict'
import test from 'node:test'
import {
  compareNatural,
  dropNodeById,
  hasNodeOrderChanged,
  mergeNodeOrderWithFreshList,
  moveNodeByIndex,
  sortNodesByName,
  sortNodesByRegion,
} from '../src/lib/nodeOrder.ts'

function mk(id, name, countryCode = '', online = true) {
  return { id, name, country_code: countryCode, online }
}

test('NODESORT: moveNodeByIndex and dropNodeById reorder accurately and reject no-ops', () => {
  const list = [mk(1, 'A'), mk(2, 'B'), mk(3, 'C')]

  // 首尾越界或同位返回 null
  assert.equal(moveNodeByIndex(list, 0, 0), null)
  assert.equal(moveNodeByIndex(list, 0, -1), null)
  assert.equal(moveNodeByIndex(list, 2, 3), null)

  // 置顶 / 上移 / 下移 / 置底
  const movedTop = moveNodeByIndex(list, 2, 0)
  assert.deepEqual(
    movedTop.map((x) => x.id),
    [3, 1, 2],
  )
  const movedDown = moveNodeByIndex(list, 0, 1)
  assert.deepEqual(
    movedDown.map((x) => x.id),
    [2, 1, 3],
  )

  // 拖放
  assert.equal(dropNodeById(list, 1, 1), null)
  assert.equal(dropNodeById(list, 99, 1), null)
  const dropped = dropNodeById(list, 1, 3)
  assert.deepEqual(
    dropped.map((x) => x.id),
    [2, 3, 1],
  )
})

test('NODESORT: natural name sort puts HK2 before HK10', () => {
  assert.ok(compareNatural('HK2', 'HK10') < 0)
  const nodes = [
    mk(1, 'HK10'),
    mk(2, 'HK2'),
    mk(3, 'HK1'),
    mk(4, 'JP12'),
    mk(5, 'JP3'),
  ]
  const sorted = sortNodesByName(nodes)
  assert.deepEqual(
    sorted.map((n) => n.name),
    ['HK1', 'HK2', 'HK10', 'JP3', 'JP12'],
  )
})

test('NODESORT: region sort groups by country_code, natural-sorts within region, puts empty region last', () => {
  const nodes = [
    mk(1, 'NoRegion-2', ''),
    mk(2, 'US10', 'US'),
    mk(3, 'HK2', 'HK'),
    mk(4, 'NoRegion-1', ''),
    mk(5, 'US2', 'US'),
    mk(6, 'HK10', 'HK'),
  ]
  const sorted = sortNodesByRegion(nodes)
  assert.deepEqual(
    sorted.map((n) => n.name),
    ['HK2', 'HK10', 'US2', 'US10', 'NoRegion-1', 'NoRegion-2'],
  )
})

test('NODESORT: mergeNodeOrderWithFreshList preserves dragged order while updating live status', () => {
  const draftIds = [3, 1, 2]
  const fresh = [
    mk(1, 'Alpha', 'JP', false), // 状态从在线变为离线
    mk(2, 'Beta', 'SG', true),
    mk(3, 'Gamma', 'US', true),
  ]
  const { ordered, hasListDrift } = mergeNodeOrderWithFreshList(draftIds, fresh)
  assert.equal(hasListDrift, false)
  assert.deepEqual(
    ordered.map((n) => n.id),
    [3, 1, 2],
  )
  assert.equal(ordered[1].online, false)

  // 后台新增节点 4、删除节点 2：标记 hasListDrift=true 且新节点追加到末尾
  const freshDrifted = [mk(1, 'Alpha', 'JP', true), mk(3, 'Gamma', 'US', true), mk(4, 'Delta', 'HK', true)]
  const drifted = mergeNodeOrderWithFreshList(draftIds, freshDrifted)
  assert.equal(drifted.hasListDrift, true)
  assert.deepEqual(
    drifted.ordered.map((n) => n.id),
    [3, 1, 4],
  )
})

test('NODESORT: hasNodeOrderChanged detects order differences accurately', () => {
  assert.equal(hasNodeOrderChanged([1, 2, 3], [1, 2, 3]), false)
  assert.equal(hasNodeOrderChanged([1, 2, 3], [1, 3, 2]), true)
  assert.equal(hasNodeOrderChanged([1, 2], [1, 2, 3]), true)
})

test('NODESORT: region sort uses auto-detected region when manual region is empty', () => {
  const auto = { ...mk(1, 'Auto', ''), effective_country_code: 'HK' }
  const sorted = sortNodesByRegion([mk(3, 'None', ''), mk(2, 'Manual', 'US'), auto])
  assert.deepEqual(sorted.map((n) => n.id), [1, 2, 3])
})
