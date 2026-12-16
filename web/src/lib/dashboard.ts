export interface ComparisonDelta {
  pct: number
  text: string
  direction: 'up' | 'down' | 'flat'
}

/**
 * 计算与历史同期相比的涨跌百分比。
 * 历史同期无数据（null/undefined）或历史为 0 时返回 null（前端显示「—」，不造假百分比）。
 */
export function computeComparisonDelta(
  current: number,
  previous: number | null | undefined,
): ComparisonDelta | null {
  if (previous == null || !Number.isFinite(previous) || previous <= 0) {
    return null
  }
  if (!Number.isFinite(current) || current < 0) {
    return null
  }
  const pct = ((current - previous) / previous) * 100
  const rounded = Number(pct.toFixed(1))
  if (Math.abs(rounded) < 0.05) {
    return { pct: 0, text: '0.0%', direction: 'flat' }
  }
  return {
    pct: rounded,
    text: `${rounded > 0 ? '+' : ''}${rounded.toFixed(1)}%`,
    direction: rounded > 0 ? 'up' : 'down',
  }
}

/** 计算占比百分比（0–100）。total <= 0 时返回 0。 */
export function computeSharePct(part: number, total: number): number {
  if (!Number.isFinite(part) || !Number.isFinite(total) || total <= 0 || part <= 0) {
    return 0
  }
  return Math.min(100, Math.max(0, (part / total) * 100))
}

export interface TightestQuotaNode {
  id: number
  name: string
  usedBytes: number
  quotaBytes: number
  usedPct: number
  exceeded: boolean
}

/** 找出流量额度最紧张（已用百分比最高）的服务器；没有任何服务器设置额度时返回 null。 */
export function findTightestQuotaNode(
  nodes: ReadonlyArray<{
    id: number
    name: string
    quota_bytes?: number
    quota_exceeded?: boolean
    quota?: {
      used_bytes?: number
      quota_bytes?: number
      exceeded?: boolean
    } | null
  }>,
): TightestQuotaNode | null {
  let best: TightestQuotaNode | null = null
  for (const n of nodes) {
    const limit = n.quota?.quota_bytes ?? n.quota_bytes ?? 0
    if (!limit || limit <= 0) continue
    const used = n.quota?.used_bytes ?? 0
    const pct = Math.max(0, (used / limit) * 100)
    const exceeded = Boolean(n.quota?.exceeded ?? n.quota_exceeded) || pct >= 100
    if (!best || pct > best.usedPct || (pct === best.usedPct && used > best.usedBytes)) {
      best = {
        id: n.id,
        name: n.name,
        usedBytes: used,
        quotaBytes: limit,
        usedPct: pct,
        exceeded,
      }
    }
  }
  return best
}

export interface ProtocolShareItem {
  protocol: string
  bytes: number
  up: number
  down: number
  count: number
  sharePct: number
}

/** 按协议汇总流量、上下行与节点数并计算占比，按用量降序排列。 */
export function aggregateProtocolShares(
  items: ReadonlyArray<{ protocol: string; totalBytes: number; up?: number; down?: number }>,
): ProtocolShareItem[] {
  const map = new Map<string, { bytes: number; up: number; down: number; count: number }>()
  let grandTotal = 0
  for (const it of items) {
    const proto = (it.protocol || 'unknown').toLowerCase()
    const b = Math.max(0, it.totalBytes || 0)
    if (b <= 0) continue
    const up = Math.max(0, it.up ?? 0)
    const down = Math.max(0, it.down ?? 0)
    const cur = map.get(proto)
    if (cur) {
      cur.bytes += b
      cur.up += up
      cur.down += down
      cur.count += 1
    } else {
      map.set(proto, { bytes: b, up, down, count: 1 })
    }
    grandTotal += b
  }
  if (grandTotal <= 0) return []
  return Array.from(map.entries())
    .map(([protocol, g]) => ({
      protocol,
      bytes: g.bytes,
      up: g.up,
      down: g.down,
      count: g.count,
      sharePct: computeSharePct(g.bytes, grandTotal),
    }))
    .sort((a, b) => b.bytes - a.bytes || a.protocol.localeCompare(b.protocol))
}

/**
 * 计算左右两张排行卡的均衡展示上限：
 * 两边均有数据时取 min(maxLimit, max(min(left, right), minFloor))，避免一侧 10 行、另一侧 2 行造成大块底部留白。
 */
export function computeBalancedRankLimit(
  leftCount: number,
  rightCount: number,
  maxLimit = 10,
  minFloor = 5,
): number {
  const l = Math.min(Math.max(0, leftCount), maxLimit)
  const r = Math.min(Math.max(0, rightCount), maxLimit)
  if (l === 0 || r === 0) return maxLimit
  return Math.min(maxLimit, Math.max(Math.min(l, r), minFloor))
}

/**
 * 计算概览底部「线路质量」与「即将到期与额度」统一行数上限 K：
 * - 两张卡均有数据时，K = clamp(min(probeCount, expiryCount), 3, 6)
 * - 只有一张卡有数据时，K = min(6, 该卡条数)
 * - 均无数据时返回默认 3
 */
export function computeInsightsRowLimit(probeCount: number, expiryCount: number): number {
  const p = Math.max(0, Math.floor(probeCount))
  const e = Math.max(0, Math.floor(expiryCount))
  if (p > 0 && e > 0) {
    return Math.min(6, Math.max(3, Math.min(p, e)))
  }
  const single = p > 0 ? p : e
  if (single <= 0) return 3
  return Math.min(6, single)
}

/**
 * 在协议较少（1–3 个）时，按行预算 K 与各协议可见订阅节点数分配每个协议块内展示的订阅节点行数：
 * - 1 个协议：最多 min(6, max(1, K)) 行（如 K=6 时 5–6 行，K=3 时 3 行）
 * - 2 个协议：总预算 K>=5 时取 K（各 2–3 行），K=4 取 4（各 2 行），K<=3 取 2（各 1 行）
 * - 3 个协议：K>=5 时总预算 3（各 1 行）；K<=4 时返回 [0,0,0]（紧凑协议块不展开明细，避免撑高整排导致另两卡行内拉空）
 * 若某协议可用节点不足，多余配额按轮询补给其余仍有余量的协议。
 */
export function allocateProtocolBreakdownRows(
  availableCounts: readonly number[],
  rowBudgetK: number,
): number[] {
  const n = availableCounts.length
  if (n === 0 || n > 3) return availableCounts.map(() => 0)

  const k = Math.max(1, Math.min(6, Math.floor(rowBudgetK)))
  let totalBudget: number
  if (n === 1) {
    totalBudget = k
  } else if (n === 2) {
    totalBudget = k >= 5 ? k : k === 4 ? 4 : 2
  } else {
    totalBudget = k >= 5 ? 3 : 0
  }

  const caps = availableCounts.map((c) => Math.max(0, Math.floor(c)))
  const allocated = new Array<number>(n).fill(0)
  let remaining = totalBudget

  while (remaining > 0) {
    let progressed = false
    for (let i = 0; i < n && remaining > 0; i++) {
      if (allocated[i] < caps[i]) {
        allocated[i] += 1
        remaining -= 1
        progressed = true
      }
    }
    if (!progressed) break
  }

  return allocated
}

export interface NodeProbeQualitySummary {
  nodeId: number
  nodeName: string
  avgMs: number | null // 没有任何成功响应目标时为 null（界面显示「超时」）
  lossPct: number
  targetCount: number
  successCount: number
  allTimeout: boolean
  score: number // 越大越差（丢包权重高于延迟）
}

/** 按服务器汇总探测矩阵的平均延迟与丢包率：仅统计有成功响应的目标计算延迟，全部超时的排最前。 */
export function summarizeProbeQualityByNode(
  cells: ReadonlyArray<{
    node_id: number
    node_name: string
    avg_ms: number
    loss_pct: number
    has_data?: boolean
  }>,
): NodeProbeQualitySummary[] {
  const grouped = new Map<
    number,
    { name: string; sumMs: number; successCount: number; sumLoss: number; count: number }
  >()
  for (const c of cells) {
    if (c.has_data === false) continue
    if (c.avg_ms <= 0 && c.loss_pct <= 0) continue
    const loss = Math.max(0, c.loss_pct)
    const hasSuccess = c.avg_ms > 0 && loss < 100
    const cur = grouped.get(c.node_id)
    if (cur) {
      if (hasSuccess) {
        cur.sumMs += c.avg_ms
        cur.successCount += 1
      }
      cur.sumLoss += loss
      cur.count += 1
    } else {
      grouped.set(c.node_id, {
        name: c.node_name,
        sumMs: hasSuccess ? c.avg_ms : 0,
        successCount: hasSuccess ? 1 : 0,
        sumLoss: loss,
        count: 1,
      })
    }
  }
  return Array.from(grouped.entries())
    .map(([nodeId, g]) => {
      const lossPct = g.sumLoss / g.count
      const allTimeout = g.successCount === 0
      const avgMs = allTimeout ? null : g.sumMs / g.successCount
      // 丢包 1% 等价于 +25ms 惩罚，确保高丢包排在前面；全部超时在排序中置顶
      const score = lossPct * 25 + (avgMs ?? 0)
      return {
        nodeId,
        nodeName: g.name,
        avgMs,
        lossPct,
        targetCount: g.count,
        successCount: g.successCount,
        allTimeout,
        score,
      }
    })
    .sort(
      (a, b) =>
        (b.allTimeout ? 1 : 0) - (a.allTimeout ? 1 : 0) ||
        b.score - a.score ||
        a.nodeName.localeCompare(b.nodeName),
    )
}

export interface ProbeTargetQualityRow {
  key: string
  nodeId: number
  nodeName: string
  targetId: number
  targetName: string
  avgMs: number | null // 100% 丢包或无成功响应时为 null（界面显示「超时」）
  lossPct: number
  allTimeout: boolean
  score: number
}

/** 服务器较少时按「服务器 × 探测目标」逐条展开，全部超时排最前，其余按评分最差优先。 */
export function summarizeProbeQualityByTarget(
  cells: ReadonlyArray<{
    node_id: number
    node_name: string
    target_id: number
    target_name: string
    avg_ms: number
    loss_pct: number
    has_data?: boolean
  }>,
): ProbeTargetQualityRow[] {
  return cells
    .filter((c) => c.has_data !== false && (c.avg_ms > 0 || c.loss_pct > 0))
    .map((c) => {
      const lossPct = Math.max(0, c.loss_pct)
      const allTimeout = !(c.avg_ms > 0 && lossPct < 100)
      const avgMs = allTimeout ? null : c.avg_ms
      return {
        key: `${c.node_id}-${c.target_id}`,
        nodeId: c.node_id,
        nodeName: c.node_name,
        targetId: c.target_id,
        targetName: c.target_name,
        avgMs,
        lossPct,
        allTimeout,
        score: lossPct * 25 + (avgMs ?? 0),
      }
    })
    .sort(
      (a, b) =>
        (b.allTimeout ? 1 : 0) - (a.allTimeout ? 1 : 0) ||
        b.score - a.score ||
        a.nodeName.localeCompare(b.nodeName) ||
        a.targetName.localeCompare(b.targetName),
    )
}

export type UrgencySeverity = 'critical' | 'warning' | 'info'

export interface ExpiryAndQuotaEntry {
  key: string
  kind: 'user_plan' | 'node_quota' | 'cert'
  title: string
  subtitle: string
  badgeText: string
  severity: UrgencySeverity
  urgencyScore: number // 越小越紧急
  to: string
  params?: Record<string, string>
}

/** 按紧急度排序（critical > warning > info，同级按 urgencyScore 升序）。 */
export function sortExpiryAndQuotaEntries(
  entries: ReadonlyArray<ExpiryAndQuotaEntry>,
): ExpiryAndQuotaEntry[] {
  const rank: Record<UrgencySeverity, number> = { critical: 0, warning: 1, info: 2 }
  return [...entries].sort(
    (a, b) =>
      rank[a.severity] - rank[b.severity] ||
      a.urgencyScore - b.urgencyScore ||
      a.title.localeCompare(b.title),
  )
}

/** 概览「订阅节点用量」只列出未隐藏的订阅节点。 */
export function visibleSubNodes<T extends { visible: boolean }>(items: readonly T[]): T[] {
  return items.filter((it) => it.visible)
}
