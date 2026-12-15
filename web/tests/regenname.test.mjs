import assert from 'node:assert/strict'
import test from 'node:test'
import {
  computeRegenSummary,
  initRegenSelection,
  toggleIncludeCustom,
  toggleRegenItem,
} from '../src/lib/subNodeRegen.ts'

const SAMPLE_ITEMS = [
  { id: 1, changed: true, custom: false, inbound_name_custom: false },
  { id: 2, changed: true, custom: true, inbound_name_custom: false },
  { id: 3, changed: true, custom: true, inbound_name_custom: false },
  { id: 4, changed: false, custom: false, inbound_name_custom: true },
  { id: 5, changed: false, custom: false, inbound_name_custom: false },
]

test('REGENNAME: initRegenSelection checks only changed auto items by default', () => {
  const selected = initRegenSelection(SAMPLE_ITEMS)
  assert.deepEqual([...selected], [1])

  const summary = computeRegenSummary(SAMPLE_ITEMS, selected)
  assert.equal(summary.changedItems.length, 3)
  assert.equal(summary.customChangedItems.length, 2)
  assert.equal(summary.allCustomSelected, false)
  assert.equal(summary.selectedCount, 1)
  assert.deepEqual(summary.selectedIds, [1])
  assert.equal(summary.inboundCustomCount, 1)
})

test('REGENNAME: toggleIncludeCustom selects/deselects all custom items without affecting auto items', () => {
  let selected = initRegenSelection(SAMPLE_ITEMS)

  // 开启「同时覆盖自定义名称」：自动项 #1 保持勾选，自定义项 #2 #3 全部勾选
  selected = toggleIncludeCustom(SAMPLE_ITEMS, selected, true)
  let summary = computeRegenSummary(SAMPLE_ITEMS, selected)
  assert.equal(summary.allCustomSelected, true)
  assert.equal(summary.selectedCount, 3)
  assert.deepEqual(summary.selectedIds, [1, 2, 3])

  // 手动取消单个自定义项 #2：allCustomSelected 变为 false，计数为 2
  selected = toggleRegenItem(selected, 2)
  summary = computeRegenSummary(SAMPLE_ITEMS, selected)
  assert.equal(summary.allCustomSelected, false)
  assert.equal(summary.selectedCount, 2)
  assert.deepEqual(summary.selectedIds, [1, 3])

  // 关闭「同时覆盖自定义名称」：仅清空自定义项，自动项 #1 保留
  selected = toggleIncludeCustom(SAMPLE_ITEMS, selected, false)
  summary = computeRegenSummary(SAMPLE_ITEMS, selected)
  assert.equal(summary.allCustomSelected, false)
  assert.equal(summary.selectedCount, 1)
  assert.deepEqual(summary.selectedIds, [1])

  // 取消自动项 #1：selectedCount 归零
  selected = toggleRegenItem(selected, 1)
  summary = computeRegenSummary(SAMPLE_ITEMS, selected)
  assert.equal(summary.selectedCount, 0)
  assert.deepEqual(summary.selectedIds, [])
})

test('REGENNAME: empty or no-change list returns zero counts', () => {
  const noChanges = [
    { id: 10, changed: false, custom: false, inbound_name_custom: true },
    { id: 11, changed: false, custom: false, inbound_name_custom: false },
  ]
  const selected = initRegenSelection(noChanges)
  const summary = computeRegenSummary(noChanges, selected)
  assert.equal(summary.changedItems.length, 0)
  assert.equal(summary.customChangedItems.length, 0)
  assert.equal(summary.allCustomSelected, false)
  assert.equal(summary.selectedCount, 0)
  assert.equal(summary.inboundCustomCount, 1)
})
