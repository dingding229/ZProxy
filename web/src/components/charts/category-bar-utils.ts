export interface CategoryBarItem {
  key: string
  label: string
  sublabel?: string
  up: number
  down: number
}

export interface CategoryBarRow extends CategoryBarItem {
  total: number
  percent: number
  isOthers?: boolean
  otherCount?: number
}

export interface PreparedCategoryBarData {
  rows: CategoryBarRow[]
  grandTotal: number
  maxTotal: number
  hiddenCount: number
  totalCount: number
}

export const DEFAULT_CATEGORY_BAR_LIMIT = 10

/**
 * 对分类流量数据进行降序排序、占比计算，并在超出 limit 且未展开时将尾部项合并为「其他 N 项」。
 */
export function prepareCategoryBarData(
  items: CategoryBarItem[],
  opts?: { limit?: number; expanded?: boolean },
): PreparedCategoryBarData {
  const limit = opts?.limit ?? DEFAULT_CATEGORY_BAR_LIMIT
  const expanded = Boolean(opts?.expanded)

  const normalized = items.map((item) => {
    const up = Number.isFinite(item.up) && item.up > 0 ? item.up : 0
    const down = Number.isFinite(item.down) && item.down > 0 ? item.down : 0
    return {
      key: item.key,
      label: item.label,
      sublabel: item.sublabel,
      up,
      down,
      total: up + down,
    }
  })

  normalized.sort((a, b) => {
    if (b.total !== a.total) return b.total - a.total
    return a.label.localeCompare(b.label)
  })

  const grandTotal = normalized.reduce((acc, item) => acc + item.total, 0)
  const toRow = (item: (typeof normalized)[number]): CategoryBarRow => ({
    ...item,
    percent: grandTotal > 0 ? (item.total / grandTotal) * 100 : 0,
  })

  const totalCount = normalized.length
  if (expanded || totalCount <= limit) {
    const rows = normalized.map(toRow)
    const maxTotal = rows.reduce((m, r) => Math.max(m, r.total), 0)
    return { rows, grandTotal, maxTotal, hiddenCount: 0, totalCount }
  }

  const head = normalized.slice(0, limit).map(toRow)
  const tail = normalized.slice(limit)
  const otherUp = tail.reduce((acc, item) => acc + item.up, 0)
  const otherDown = tail.reduce((acc, item) => acc + item.down, 0)
  const otherTotal = otherUp + otherDown

  const othersRow: CategoryBarRow = {
    key: '__others__',
    label: `其他 ${tail.length} 项`,
    up: otherUp,
    down: otherDown,
    total: otherTotal,
    percent: grandTotal > 0 ? (otherTotal / grandTotal) * 100 : 0,
    isOthers: true,
    otherCount: tail.length,
  }

  const rows = [...head, othersRow]
  const maxTotal = rows.reduce((m, r) => Math.max(m, r.total), 0)
  return {
    rows,
    grandTotal,
    maxTotal,
    hiddenCount: tail.length,
    totalCount,
  }
}

export interface InboundDisplayMeta {
  name?: string
  tag: string
  node_name?: string
}

/**
 * 统一解析入站显示名与次要节点名：
 * - 优先使用入站显示名（name），找不到或为空时回退到 tag / 原始标识；
 * - 节点名作为次要小字（sublabel），两个入站同名时靠节点名区分。
 */
export function resolveInboundCategoryLabel(
  rawKey: string,
  rawLabel: string,
  inboundById?: Map<number, InboundDisplayMeta>,
): { label: string; sublabel?: string } {
  const id = Number(rawKey)
  const slashIdx = rawLabel.indexOf('/')
  const fallbackNode = slashIdx > 0 ? rawLabel.slice(0, slashIdx).trim() : ''
  const fallbackTag = slashIdx > 0 ? rawLabel.slice(slashIdx + 1).trim() : rawLabel.trim()

  if (inboundById && Number.isInteger(id) && id > 0) {
    const ib = inboundById.get(id)
    if (ib) {
      const displayName = (ib.name ?? '').trim() || ib.tag || fallbackTag || rawLabel
      const nodeName = (ib.node_name ?? '').trim() || fallbackNode || undefined
      return { label: displayName, sublabel: nodeName }
    }
  }

  if (fallbackNode && fallbackTag) {
    return { label: fallbackTag, sublabel: fallbackNode }
  }
  return { label: rawLabel.trim() || rawKey }
}
