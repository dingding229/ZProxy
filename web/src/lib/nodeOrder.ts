export interface OrderableNode {
  id: number
  name: string
  country_code?: string
  effective_country_code?: string
  online?: boolean
}

const naturalCollator = new Intl.Collator('zh-Hans-CN', {
  numeric: true,
  sensitivity: 'base',
})

/** 自然排序比较（如 HK2 排在 HK10 前，忽略大小写）。 */
export function compareNatural(a: string, b: string): number {
  const cmp = naturalCollator.compare(a, b)
  if (cmp !== 0) return cmp
  if (a === b) return 0
  return a < b ? -1 : 1
}

/** 按节点名称自然排序，重名按 ID 兜底。 */
export function sortNodesByName<T extends OrderableNode>(nodes: readonly T[]): T[] {
  return [...nodes].sort((a, b) => {
    const cmp = compareNatural(a.name ?? '', b.name ?? '')
    return cmp !== 0 ? cmp : a.id - b.id
  })
}

/** 生效地区：手动设置优先，否则用自动识别结果。 */
function regionOf(n: OrderableNode): string {
  return (n.effective_country_code || n.country_code || '').trim().toUpperCase()
}

/** 按生效地区排序；同地区再按名称自然排序，无地区排最后。 */
export function sortNodesByRegion<T extends OrderableNode>(nodes: readonly T[]): T[] {
  return [...nodes].sort((a, b) => {
    const ra = regionOf(a)
    const rb = regionOf(b)
    if (ra === '' && rb !== '') return 1
    if (ra !== '' && rb === '') return -1
    if (ra !== rb) return ra < rb ? -1 : 1
    const nameCmp = compareNatural(a.name ?? '', b.name ?? '')
    return nameCmp !== 0 ? nameCmp : a.id - b.id
  })
}

/** 按下标移动元素；越界或位置未变时返回 null。 */
export function moveNodeByIndex<T>(items: readonly T[], fromIdx: number, toIdx: number): T[] | null {
  if (
    fromIdx < 0 ||
    toIdx < 0 ||
    fromIdx >= items.length ||
    toIdx >= items.length ||
    fromIdx === toIdx
  ) {
    return null
  }
  const next = [...items]
  const [moved] = next.splice(fromIdx, 1)
  next.splice(toIdx, 0, moved)
  return next
}

/** 拖放重排：将 dragId 移动到 targetId 当前所在位置；无效或无变化返回 null。 */
export function dropNodeById<T extends { id: number }>(
  items: readonly T[],
  dragId: number,
  targetId: number,
): T[] | null {
  if (dragId === targetId) return null
  const fromIdx = items.findIndex((x) => x.id === dragId)
  const toIdx = items.findIndex((x) => x.id === targetId)
  if (fromIdx < 0 || toIdx < 0) return null
  return moveNodeByIndex(items, fromIdx, toIdx)
}

/** 判断当前草稿顺序相对初始基线是否发生变化。 */
export function hasNodeOrderChanged(
  baselineIds: readonly number[],
  currentIds: readonly number[],
): boolean {
  if (baselineIds.length !== currentIds.length) return true
  for (let i = 0; i < baselineIds.length; i++) {
    if (baselineIds[i] !== currentIds[i]) return true
  }
  return false
}

/**
 * 将弹窗内用户正在编辑的草稿顺序与后台刷新得到的最新节点列表合并：
 * - 保留用户已拖动的顺序，同时用最新对象替换（在线状态、名称、地址等实时更新）；
 * - 后台新增节点追加到末尾，已删除节点从草稿移除，并通过 hasListDrift 标示集合是否漂移。
 */
export function mergeNodeOrderWithFreshList<T extends { id: number }>(
  draftIds: readonly number[],
  freshNodes: readonly T[],
): { ordered: T[]; hasListDrift: boolean } {
  const freshMap = new Map<number, T>()
  for (const n of freshNodes) {
    freshMap.set(n.id, n)
  }

  const ordered: T[] = []
  const used = new Set<number>()
  let removedCount = 0

  for (const id of draftIds) {
    const fresh = freshMap.get(id)
    if (fresh) {
      ordered.push(fresh)
      used.add(id)
    } else {
      removedCount++
    }
  }

  let addedCount = 0
  for (const n of freshNodes) {
    if (!used.has(n.id)) {
      ordered.push(n)
      used.add(n.id)
      addedCount++
    }
  }

  return {
    ordered,
    hasListDrift: removedCount > 0 || addedCount > 0,
  }
}
