export interface RegenSelectableItem {
  id: number
  changed: boolean
  custom: boolean
  inbound_name_custom?: boolean
}

export interface RegenSummary<T extends RegenSelectableItem> {
  changedItems: T[]
  customChangedItems: T[]
  allCustomSelected: boolean
  selectedCount: number
  selectedIds: number[]
  inboundCustomCount: number
}

/** 初始化勾选集合：仅自动名称（changed && !custom）默认勾选，自定义名称默认不勾选。 */
export function initRegenSelection<T extends RegenSelectableItem>(items: readonly T[]): Set<number> {
  const next = new Set<number>()
  for (const it of items) {
    if (it.changed && !it.custom) {
      next.add(it.id)
    }
  }
  return next
}

/** 「同时覆盖自定义名称」开关：一次勾选或取消全部发生变化的自定义名称，不影响自动名称勾选状态。 */
export function toggleIncludeCustom<T extends RegenSelectableItem>(
  items: readonly T[],
  current: ReadonlySet<number>,
  includeCustom: boolean,
): Set<number> {
  const next = new Set(current)
  for (const it of items) {
    if (it.changed && it.custom) {
      if (includeCustom) {
        next.add(it.id)
      } else {
        next.delete(it.id)
      }
    }
  }
  return next
}

/** 切换单条节点的勾选状态。 */
export function toggleRegenItem(current: ReadonlySet<number>, id: number): Set<number> {
  const next = new Set(current)
  if (next.has(id)) {
    next.delete(id)
  } else {
    next.add(id)
  }
  return next
}

/** 计算弹窗展示所需的汇总信息与计数。 */
export function computeRegenSummary<T extends RegenSelectableItem>(
  items: readonly T[],
  selected: ReadonlySet<number>,
): RegenSummary<T> {
  const changedItems: T[] = []
  const customChangedItems: T[] = []
  const selectedIds: number[] = []
  let inboundCustomCount = 0

  for (const it of items) {
    if (it.inbound_name_custom) {
      inboundCustomCount++
    }
    if (!it.changed) continue
    changedItems.push(it)
    if (it.custom) {
      customChangedItems.push(it)
    }
    if (selected.has(it.id)) {
      selectedIds.push(it.id)
    }
  }

  const allCustomSelected =
    customChangedItems.length > 0 && customChangedItems.every((it) => selected.has(it.id))

  return {
    changedItems,
    customChangedItems,
    allCustomSelected,
    selectedCount: selectedIds.length,
    selectedIds,
    inboundCustomCount,
  }
}
