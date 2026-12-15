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

export interface NodeProbeQualitySummary {
  nodeId: number
  nodeName: string
  avgMs: number
  lossPct: number
  targetCount: number
  score: number // 越大越差（丢包权重高于延迟）
}

/** 按节点汇总探测矩阵的平均延迟与丢包率，最差的排在最前。 */
export function summarizeProbeQualityByNode(
  cells: ReadonlyArray<{
    node_id: number
    node_name: string
    avg_ms: number
    loss_pct: number
    has_data?: boolean
  }>,
): NodeProbeQualitySummary[] {
  const grouped = new Map<number, { name: string; sumMs: number; sumLoss: number; count: number }>()
  for (const c of cells) {
    if (c.has_data === false) continue
    if (c.avg_ms <= 0 && c.loss_pct <= 0) continue
    const cur = grouped.get(c.node_id)
    if (cur) {
      cur.sumMs += Math.max(0, c.avg_ms)
      cur.sumLoss += Math.max(0, c.loss_pct)
      cur.count += 1
    } else {
      grouped.set(c.node_id, {
        name: c.node_name,
        sumMs: Math.max(0, c.avg_ms),
        sumLoss: Math.max(0, c.loss_pct),
        count: 1,
      })
    }
  }
  return Array.from(grouped.entries())
    .map(([nodeId, g]) => {
      const avgMs = g.sumMs / g.count
      const lossPct = g.sumLoss / g.count
      // 丢包 1% 等价于 +25ms 惩罚，确保高丢包排在前面
      const score = lossPct * 25 + avgMs
      return {
        nodeId,
        nodeName: g.name,
        avgMs,
        lossPct,
        targetCount: g.count,
        score,
      }
    })
    .sort((a, b) => b.score - a.score || a.nodeName.localeCompare(b.nodeName))
}

export interface ProbeTargetQualityRow {
  key: string
  nodeId: number
  nodeName: string
  targetId: number
  targetName: string
  avgMs: number
  lossPct: number
  score: number
}

/** 节点较少时按「节点 × 探测目标」逐条展开，最差的排在最前。 */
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
      const avgMs = Math.max(0, c.avg_ms)
      const lossPct = Math.max(0, c.loss_pct)
      return {
        key: `${c.node_id}-${c.target_id}`,
        nodeId: c.node_id,
        nodeName: c.node_name,
        targetId: c.target_id,
        targetName: c.target_name,
        avgMs,
        lossPct,
        score: lossPct * 25 + avgMs,
      }
    })
    .sort(
      (a, b) =>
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
