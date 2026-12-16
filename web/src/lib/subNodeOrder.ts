export interface SortableSubNode {
  id: number
  visible: boolean
  sort: number
}

export interface GroupableSubNode extends SortableSubNode {
  node_id: number
  node_name?: string
}

export interface PartitionedSubNodes<T extends SortableSubNode> {
  visible: T[]
  hidden: T[]
  ordered: T[]
}

export interface SubNodeServerGroup<T extends GroupableSubNode> {
  nodeId: number
  nodeName: string
  visible: T[]
  hidden: T[]
  items: T[]
}

export interface SubNodeSortPayloadItem {
  id: number
  sort: number
}

/** 按 sort 升序、id 升序比较两个订阅节点（段内稳定排序）。 */
export function compareSubNodeBySort(a: SortableSubNode, b: SortableSubNode): number {
  if (a.sort !== b.sort) return a.sort - b.sort
  return a.id - b.id
}

/**
 * 将订阅节点按显示状态分为两段：显示段在上、隐藏段在下，段内均按 sort 升序（id 兜底）。
 * 隐藏本身不修改 sort 值，因此未调整顺序时重新显示会自动回到原位置。
 */
export function partitionSubNodes<T extends SortableSubNode>(
  items: readonly T[],
): PartitionedSubNodes<T> {
  const visible: T[] = []
  const hidden: T[] = []
  for (const item of items) {
    if (item.visible) visible.push(item)
    else hidden.push(item)
  }
  visible.sort(compareSubNodeBySort)
  hidden.sort(compareSubNodeBySort)
  return {
    visible,
    hidden,
    ordered: [...visible, ...hidden],
  }
}

/**
 * 按服务器分组，服务器组按组内最靠前节点在全局分段顺序中的位置排列；
 * 每个服务器组内同样显示段在上、隐藏段在下，段内按 sort 升序。
 */
export function groupSubNodesByServer<T extends GroupableSubNode>(
  items: readonly T[],
): SubNodeServerGroup<T>[] {
  const { ordered } = partitionSubNodes(items)
  const map = new Map<number, SubNodeServerGroup<T>>()
  for (const sn of ordered) {
    let g = map.get(sn.node_id)
    if (!g) {
      g = {
        nodeId: sn.node_id,
        nodeName: sn.node_name || `服务器 #${sn.node_id}`,
        visible: [],
        hidden: [],
        items: [],
      }
      map.set(sn.node_id, g)
    }
    if (sn.visible) g.visible.push(sn)
    else g.hidden.push(sn)
    g.items.push(sn)
  }
  return Array.from(map.values())
}

/** 计算仅面向显示节点的连续序号（1..N），隐藏节点不包含在映射中（界面显示「—」）。 */
export function buildVisibleRankMap<T extends SortableSubNode>(
  items: readonly T[],
): Map<number, number> {
  const { visible } = partitionSubNodes(items)
  const map = new Map<number, number>()
  visible.forEach((sn, idx) => {
    map.set(sn.id, idx + 1)
  })
  return map
}

/** 判断拖放是否允许：仅允许同一显示段（同为显示或同为隐藏）内的不同节点互相拖放。 */
export function canDropSubNode<T extends SortableSubNode>(
  allItems: readonly T[],
  dragId: number | null,
  targetId: number,
): boolean {
  if (dragId === null || dragId === targetId) return false
  let dragItem: T | undefined
  let targetItem: T | undefined
  for (const item of allItems) {
    if (item.id === dragId) dragItem = item
    else if (item.id === targetId) targetItem = item
  }
  if (!dragItem || !targetItem) return false
  return dragItem.visible === targetItem.visible
}

/**
 * 在全局视图中将节点移动到其所在段（显示段或隐藏段）的目标下标，
 * 返回「显示段 + 隐藏段」的完整新顺序；跨段、越界或无变化时返回 null。
 */
export function moveSubNodeInSegment<T extends SortableSubNode>(
  allItems: readonly T[],
  id: number,
  targetSegmentIdx: number,
): T[] | null {
  const { visible, hidden } = partitionSubNodes(allItems)
  const visIdx = visible.findIndex((x) => x.id === id)
  if (visIdx >= 0) {
    if (targetSegmentIdx < 0 || targetSegmentIdx >= visible.length || targetSegmentIdx === visIdx) {
      return null
    }
    const nextVisible = [...visible]
    const [moved] = nextVisible.splice(visIdx, 1)
    nextVisible.splice(targetSegmentIdx, 0, moved)
    return [...nextVisible, ...hidden]
  }
  const hidIdx = hidden.findIndex((x) => x.id === id)
  if (hidIdx >= 0) {
    if (targetSegmentIdx < 0 || targetSegmentIdx >= hidden.length || targetSegmentIdx === hidIdx) {
      return null
    }
    const nextHidden = [...hidden]
    const [moved] = nextHidden.splice(hidIdx, 1)
    nextHidden.splice(targetSegmentIdx, 0, moved)
    return [...visible, ...nextHidden]
  }
  return null
}

/**
 * 在同一段内通过拖放将 dragId 移动到 targetId 的位置；
 * 若跨段（一个显示、一个隐藏）或节点不存在，返回 null。
 */
export function dropSubNodeInSegment<T extends SortableSubNode>(
  allItems: readonly T[],
  dragId: number,
  targetId: number,
): T[] | null {
  if (dragId === targetId) return null
  const { visible, hidden } = partitionSubNodes(allItems)

  const fromVis = visible.findIndex((x) => x.id === dragId)
  const toVis = visible.findIndex((x) => x.id === targetId)
  if (fromVis >= 0 && toVis >= 0) {
    const nextVisible = [...visible]
    const [moved] = nextVisible.splice(fromVis, 1)
    nextVisible.splice(toVis, 0, moved)
    return [...nextVisible, ...hidden]
  }

  const fromHid = hidden.findIndex((x) => x.id === dragId)
  const toHid = hidden.findIndex((x) => x.id === targetId)
  if (fromHid >= 0 && toHid >= 0) {
    const nextHidden = [...hidden]
    const [moved] = nextHidden.splice(fromHid, 1)
    nextHidden.splice(toHid, 0, moved)
    return [...visible, ...nextHidden]
  }

  return null
}

/**
 * 分组视图内同段上移/下移：在界面实际顺序（显示段 + 隐藏段）中与同服务器同段的相邻节点交换位置，
 * 返回完整新顺序；禁止跨段交换。
 */
export function moveSubNodeInServerGroup<T extends GroupableSubNode>(
  allItems: readonly T[],
  groupSegmentItems: readonly T[],
  segmentIdx: number,
  delta: -1 | 1,
): T[] | null {
  const targetIdx = segmentIdx + delta
  if (segmentIdx < 0 || targetIdx < 0 || targetIdx >= groupSegmentItems.length) return null
  const a = groupSegmentItems[segmentIdx]
  const b = groupSegmentItems[targetIdx]
  if (!a || !b || a.id === b.id || a.visible !== b.visible) return null

  const { ordered } = partitionSubNodes(allItems)
  const aIdx = ordered.findIndex((x) => x.id === a.id)
  const bIdx = ordered.findIndex((x) => x.id === b.id)
  if (aIdx < 0 || bIdx < 0 || aIdx === bIdx) return null

  const next = [...ordered]
  const tmp = next[aIdx]
  next[aIdx] = next[bIdx]
  next[bIdx] = tmp
  return next
}

/** 按「显示段 + 隐藏段」完整顺序生成 reorder 接口提交负载（步长 10）。 */
export function buildSubNodeReorderPayload(
  ordered: readonly SortableSubNode[],
): SubNodeSortPayloadItem[] {
  return ordered.map((item, idx) => ({ id: item.id, sort: (idx + 1) * 10 }))
}
