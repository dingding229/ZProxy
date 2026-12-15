import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildSubNodeReorderPayload,
  buildVisibleRankMap,
  canDropSubNode,
  dropSubNodeInSegment,
  groupSubNodesByServer,
  moveSubNodeInSegment,
  moveSubNodeInServerGroup,
  partitionSubNodes,
} from '../src/lib/subNodeOrder.ts'

function mk(id, nodeId, nodeName, visible, sort) {
  return { id, node_id: nodeId, node_name: nodeName, visible, sort }
}

test('HIDBOTTOM: partitionSubNodes places visible above hidden and sorts each segment by sort', () => {
  const items = [
    mk(1, 10, 'HK', false, 10),
    mk(2, 10, 'HK', true, 30),
    mk(3, 20, 'JP', true, 20),
    mk(4, 20, 'JP', false, 5),
  ]
  const part = partitionSubNodes(items)
  assert.deepEqual(
    part.visible.map((x) => x.id),
    [3, 2],
  )
  assert.deepEqual(
    part.hidden.map((x) => x.id),
    [4, 1],
  )
  assert.deepEqual(
    part.ordered.map((x) => x.id),
    [3, 2, 4, 1],
  )

  const ranks = buildVisibleRankMap(items)
  assert.equal(ranks.get(3), 1)
  assert.equal(ranks.get(2), 2)
  assert.equal(ranks.has(4), false)
  assert.equal(ranks.has(1), false)
})

test('HIDBOTTOM: hiding keeps sort so re-showing returns node to its original position', () => {
  const initial = [
    mk(1, 10, 'HK', true, 10),
    mk(2, 10, 'HK', true, 20),
    mk(3, 20, 'JP', true, 30),
  ]
  // 隐藏第 1 个节点（sort 仍为 10）
  const afterHide = initial.map((x) => (x.id === 1 ? { ...x, visible: false } : x))
  const hiddenPart = partitionSubNodes(afterHide)
  assert.deepEqual(
    hiddenPart.visible.map((x) => x.id),
    [2, 3],
  )
  assert.deepEqual(
    hiddenPart.hidden.map((x) => x.id),
    [1],
  )
  assert.deepEqual(
    hiddenPart.ordered.map((x) => x.id),
    [2, 3, 1],
  )

  // 未调整顺序，重新显示后回到第一位
  const afterReshow = afterHide.map((x) => (x.id === 1 ? { ...x, visible: true } : x))
  const reshowPart = partitionSubNodes(afterReshow)
  assert.deepEqual(
    reshowPart.visible.map((x) => x.id),
    [1, 2, 3],
  )
  assert.deepEqual(reshowPart.hidden, [])
})

test('HIDBOTTOM: in-segment moves & drag-drop stay within segment and submit full reorder payload', () => {
  // 故意让隐藏节点 sort 更小，验证界面分段顺序而不是原始 allSubNodes 下标
  const items = [
    mk(10, 1, 'HK', false, 10),
    mk(20, 1, 'HK', true, 20),
    mk(30, 2, 'JP', true, 30),
    mk(40, 2, 'JP', false, 40),
    mk(50, 3, 'US', true, 50),
  ]
  // 界面实际顺序：visible=[20, 30, 50], hidden=[10, 40]

  // 1. 最后一个显示节点(50)不能下移越界
  assert.equal(moveSubNodeInSegment(items, 50, 3), null)
  // 2. 第一个隐藏节点(10)不能上移越界
  assert.equal(moveSubNodeInSegment(items, 10, -1), null)
  // 3. 显示段内把 50 移到顶部 -> [50, 20, 30, 10, 40]
  const movedTop = moveSubNodeInSegment(items, 50, 0)
  assert.ok(movedTop)
  assert.deepEqual(
    movedTop.map((x) => x.id),
    [50, 20, 30, 10, 40],
  )
  assert.deepEqual(buildSubNodeReorderPayload(movedTop), [
    { id: 50, sort: 10 },
    { id: 20, sort: 20 },
    { id: 30, sort: 30 },
    { id: 10, sort: 40 },
    { id: 40, sort: 50 },
  ])

  // 4. 隐藏段内把 40 移到隐藏段顶部 -> [20, 30, 50, 40, 10]
  const movedHidden = moveSubNodeInSegment(items, 40, 0)
  assert.ok(movedHidden)
  assert.deepEqual(
    movedHidden.map((x) => x.id),
    [20, 30, 50, 40, 10],
  )

  // 5. 跨段拖放禁止
  assert.equal(canDropSubNode(items, 20, 10), false)
  assert.equal(canDropSubNode(items, 10, 20), false)
  assert.equal(dropSubNodeInSegment(items, 20, 10), null)
  assert.equal(dropSubNodeInSegment(items, 10, 50), null)

  // 6. 同段拖放允许，且保留全部 5 个节点
  assert.equal(canDropSubNode(items, 20, 50), true)
  const dropped = dropSubNodeInSegment(items, 20, 50)
  assert.ok(dropped)
  assert.deepEqual(
    dropped.map((x) => x.id),
    [30, 50, 20, 10, 40],
  )
  assert.equal(buildSubNodeReorderPayload(dropped).length, items.length)
})

test('HIDBOTTOM: grouped view keeps visible above hidden per server and restricts swaps to same segment', () => {
  const items = [
    mk(1, 100, 'HK', false, 10),
    mk(2, 100, 'HK', true, 20),
    mk(3, 200, 'JP', true, 15),
    mk(4, 100, 'HK', true, 40),
    mk(5, 100, 'HK', false, 50),
  ]
  const groups = groupSubNodesByServer(items)
  // JP 最靠前显示节点 sort=15 < HK 最靠前显示节点 sort=20，因此 JP 组排在前面
  assert.deepEqual(
    groups.map((g) => g.nodeName),
    ['JP', 'HK'],
  )
  const hk = groups[1]
  assert.deepEqual(
    hk.visible.map((x) => x.id),
    [2, 4],
  )
  assert.deepEqual(
    hk.hidden.map((x) => x.id),
    [1, 5],
  )

  // HK 显示段最后一个(4)不能向下越界到隐藏段
  assert.equal(moveSubNodeInServerGroup(items, hk.visible, 1, 1), null)
  // HK 隐藏段第一个(1)不能向上越界到显示段
  assert.equal(moveSubNodeInServerGroup(items, hk.hidden, 0, -1), null)

  // HK 显示段内交换 2 和 4：完整顺序应从 [3, 2, 4, 1, 5] 变为 [3, 4, 2, 1, 5]
  const swapped = moveSubNodeInServerGroup(items, hk.visible, 0, 1)
  assert.ok(swapped)
  assert.deepEqual(
    swapped.map((x) => x.id),
    [3, 4, 2, 1, 5],
  )
  assert.equal(buildSubNodeReorderPayload(swapped).length, items.length)
})
