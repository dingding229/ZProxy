import type { AggregatedConn, ConnInfo, ConnTargetGroup, UserAccessEntry } from '@/api/types'

export function pathLabel(c: AggregatedConn) {
  return c.via?.length ? `经 ${c.via.map(h => h.node_name || `服务器 #${h.node_id}`).join(' → ')}` : ''
}

export function forwardHint(c: ConnInfo, local = false) {
  if (!c.upstream_local) return '升级服务器 Agent 后可合并显示'
  if (local) return '这里只显示本服务器连接，请在实时连接页查看合并路径'
  if (c.merge_reason === 'ambiguous') return '存在多个匹配连接，无法唯一确定路径'
  return '未找到唯一匹配的在线下一跳或落地连接，单独显示'
}

export function recentTargets(entries: UserAccessEntry[], node: number, tag: string) {
  const groups = new Map<string, { target: string; last: number; count: number }>()
  for (const e of entries) {
    if (e.node_id !== node || e.inbound !== tag) continue
    const target = e.destination.trim() || e.dest_ip.trim()
    if (!target) continue
    const g = groups.get(target) ?? { target, last: 0, count: 0 }
    g.last = Math.max(g.last, e.time)
    g.count++
    groups.set(target, g)
  }
  return [...groups.values()].sort((a, b) => b.last - a.last).slice(0, 10)
}

export async function disconnectRows<T extends AggregatedConn>(rows: T[], send: (node: number, ids: string[]) => Promise<unknown>) {
  const groups = new Map<number, Set<string>>()
  for (const row of rows) {
    for (const hop of [...(row.via ?? []), row]) {
      const ids = groups.get(hop.node_id) ?? new Set<string>()
      ids.add(hop.id)
      groups.set(hop.node_id, ids)
    }
  }
  const nodes = [...groups.keys()]
  const results = await Promise.allSettled(nodes.map(async node => send(node, [...groups.get(node)!])))
  const failed = new Set(nodes.filter((_, i) => results[i].status === 'rejected'))
  const complete = rows.filter(row => !failed.has(row.node_id) && !row.via?.some(h => failed.has(h.node_id)))
  return { nodes, failed, complete }
}

// Never infer scope from filtered/visible rows or fall back to a different server.
export function liveTargetSummary(conn: ConnInfo, node: number, groups?: ConnTargetGroup[]) {
  const shared = conn.target_scope === 'user'
  const items = (shared
    ? groups?.find(g => g.node_id === node && g.user_id === conn.user_id && g.inbound_tag === conn.inbound_tag)?.targets
    : conn.target_scope === 'conn' ? conn.targets : undefined) ?? []
  const first = items[0]
  const label = !conn.target_scope ? '升级服务器 Agent 查看当前目标'
    : !first ? (conn.targets_truncated ? '目标采集不完整' : '无活动目标')
    : shared ? `该用户当前目标 ${items.length} 个`
    : first.domain || first.destination
  return { items, label, shared, extra: shared ? 0 : Math.max(0, items.length - 1) }
}

export function sessionCountBeforeMerge(rows: AggregatedConn[]) {
  return rows.reduce((sum, row) => sum + 1 + (row.via?.length ?? 0), 0)
}

export function infrastructureLabel(c: Pick<ConnInfo, 'source_kind' | 'source_name' | 'source_node_id'>) {
  switch (c.source_kind) {
    case 'relay_server': return `中转服务器 ${c.source_name || (c.source_node_id ? `#${c.source_node_id}` : '')}`.trim()
    case 'ext_entry': return `外部入口 ${c.source_name || ''}`.trim()
    case 'unknown': return '来源待确认'
    default: return ''
  }
}
