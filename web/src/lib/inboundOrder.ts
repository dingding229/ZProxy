/**
 * 入站随机端口辅助、排序弹窗与表格列头临时排序纯函数模块（INBSORT）。
 * 零路径别名依赖，便于 Node --test 直接单测。
 */

export type RandomPortNetwork = 'tcp' | 'udp' | 'tcp+udp'

export function resolveRandomPortNetwork(
  protocol: string,
  opts?: { udp?: boolean },
): RandomPortNetwork {
  switch (protocol) {
    case 'hysteria2':
      return 'udp'
    case 'anytls':
      return 'tcp'
    case 'snell':
      return 'tcp+udp'
    case 'ss2022':
    case 'socks5':
      return opts?.udp === false ? 'tcp' : 'tcp+udp'
    default:
      return opts?.udp ? 'tcp+udp' : 'tcp'
  }
}

export function computePortRangeCount(
  startStr: string,
  endStr: string,
  defaultCount = 101,
): number {
  const s = Number.parseInt(startStr.trim(), 10)
  const e = Number.parseInt(endStr.trim(), 10)
  if (Number.isFinite(s) && Number.isFinite(e) && s >= 1 && e >= s && e <= 65535) {
    return Math.min(1000, Math.max(1, e - s + 1))
  }
  return defaultCount
}

export function moveInboundByIndex<T>(list: readonly T[], fromIdx: number, toIdx: number): T[] | null {
  if (
    fromIdx < 0 ||
    fromIdx >= list.length ||
    toIdx < 0 ||
    toIdx >= list.length ||
    fromIdx === toIdx
  ) {
    return null
  }
  const next = list.slice()
  const [item] = next.splice(fromIdx, 1)
  next.splice(toIdx, 0, item)
  return next
}

export function dropInboundById<T extends { id: number }>(
  list: readonly T[],
  dragId: number,
  targetId: number,
): T[] | null {
  if (dragId === targetId) return null
  const fromIdx = list.findIndex((it) => it.id === dragId)
  const toIdx = list.findIndex((it) => it.id === targetId)
  if (fromIdx < 0 || toIdx < 0) return null
  return moveInboundByIndex(list, fromIdx, toIdx)
}

export function hasInboundOrderChanged(
  baselineIds: readonly number[],
  currentIds: readonly number[],
): boolean {
  if (baselineIds.length !== currentIds.length) return true
  for (let i = 0; i < baselineIds.length; i += 1) {
    if (baselineIds[i] !== currentIds[i]) return true
  }
  return false
}

export function mergeInboundOrderWithFreshList<T extends { id: number }>(
  draftIds: readonly number[],
  fresh: readonly T[],
): { ordered: T[] } {
  if (draftIds.length === 0) {
    return { ordered: fresh.slice() }
  }
  const byId = new Map<number, T>()
  for (const it of fresh) byId.set(it.id, it)
  const ordered: T[] = []
  const used = new Set<number>()
  for (const id of draftIds) {
    const it = byId.get(id)
    if (it) {
      ordered.push(it)
      used.add(id)
    }
  }
  for (const it of fresh) {
    if (!used.has(it.id)) ordered.push(it)
  }
  return { ordered }
}

export interface SortableInboundLike {
  id: number
  node_id: number
  nodeName?: string
  name?: string
  tag: string
  protocol: string
  port: number
  access_log?: boolean
  enabled?: boolean
  settings?: Record<string, unknown>
}

export function getInboundSortName(ib: Pick<SortableInboundLike, 'name' | 'tag'>): string {
  const n = (ib.name ?? '').trim()
  return n || ib.tag || ''
}

export function getInboundEffectivePort(
  ib: Pick<SortableInboundLike, 'port' | 'settings'>,
): number {
  const s = ib.settings
  if (s && typeof s.port_range_start === 'number' && s.port_range_start > 0) {
    return s.port_range_start
  }
  return ib.port ?? 0
}

export function sortInboundsByName<T extends SortableInboundLike>(list: readonly T[]): T[] {
  return list.slice().sort((a, b) => {
    const cmp = getInboundSortName(a).localeCompare(getInboundSortName(b), 'zh-CN', {
      numeric: true,
      sensitivity: 'base',
    })
    return cmp !== 0 ? cmp : a.id - b.id
  })
}

export function sortInboundsByProtocol<T extends SortableInboundLike>(list: readonly T[]): T[] {
  return list.slice().sort((a, b) => {
    const cmp = a.protocol.localeCompare(b.protocol, 'en', { sensitivity: 'base' })
    if (cmp !== 0) return cmp
    const ncmp = getInboundSortName(a).localeCompare(getInboundSortName(b), 'zh-CN', {
      numeric: true,
      sensitivity: 'base',
    })
    return ncmp !== 0 ? ncmp : a.id - b.id
  })
}

export function sortInboundsByPort<T extends SortableInboundLike>(list: readonly T[]): T[] {
  return list.slice().sort((a, b) => {
    const pa = getInboundEffectivePort(a)
    const pb = getInboundEffectivePort(b)
    if (pa !== pb) return pa - pb
    return a.id - b.id
  })
}

export function pickDefaultReorderNodeId(
  nodes: readonly { id: number }[],
  inbounds: readonly { node_id: number }[],
  filterNode: string,
): number {
  if (filterNode && filterNode !== 'all') {
    const nid = Number(filterNode)
    if (Number.isInteger(nid) && nodes.some((n) => n.id === nid)) {
      return nid
    }
  }
  const counts = new Map<number, number>()
  for (const ib of inbounds) {
    counts.set(ib.node_id, (counts.get(ib.node_id) ?? 0) + 1)
  }
  for (const n of nodes) {
    if ((counts.get(n.id) ?? 0) >= 2) return n.id
  }
  for (const n of nodes) {
    if ((counts.get(n.id) ?? 0) >= 1) return n.id
  }
  return nodes[0]?.id ?? 0
}

export type InboundTableSortKey = 'name' | 'node' | 'protocol' | 'port' | 'access_log' | 'enabled'
export type InboundSortDir = 'asc' | 'desc'

const VALID_SORT_KEYS = new Set<string>(['name', 'node', 'protocol', 'port', 'access_log', 'enabled'])

export function parseInboundSortParams(
  rawKey: string,
  rawDir: string,
): { sortBy: InboundTableSortKey | ''; sortDir: InboundSortDir | '' } {
  if (!VALID_SORT_KEYS.has(rawKey)) {
    return { sortBy: '', sortDir: '' }
  }
  const dir: InboundSortDir = rawDir === 'desc' ? 'desc' : 'asc'
  return { sortBy: rawKey as InboundTableSortKey, sortDir: dir }
}

/** 列头点击三态循环：无排序 -> 升序 -> 降序 -> 恢复默认 */
export function cycleInboundSort(
  curKey: InboundTableSortKey | '',
  curDir: InboundSortDir | '',
  clickedKey: InboundTableSortKey,
): { sortBy: InboundTableSortKey | ''; sortDir: InboundSortDir | '' } {
  if (curKey !== clickedKey) {
    return { sortBy: clickedKey, sortDir: 'asc' }
  }
  if (curDir === 'asc') {
    return { sortBy: clickedKey, sortDir: 'desc' }
  }
  return { sortBy: '', sortDir: '' }
}

export function sortInboundsForTable<T extends SortableInboundLike>(
  items: readonly T[],
  sortBy: InboundTableSortKey | '',
  sortDir: InboundSortDir | '',
): T[] {
  if (!sortBy || !sortDir) return items.slice()
  const mul = sortDir === 'desc' ? -1 : 1
  return items
    .map((item, idx) => ({ item, idx }))
    .sort((a, b) => {
      let cmp = 0
      switch (sortBy) {
        case 'name':
          cmp = getInboundSortName(a.item).localeCompare(getInboundSortName(b.item), 'zh-CN', {
            numeric: true,
            sensitivity: 'base',
          })
          break
        case 'node':
          cmp = (a.item.nodeName ?? '').localeCompare(b.item.nodeName ?? '', 'zh-CN', {
            numeric: true,
            sensitivity: 'base',
          })
          break
        case 'protocol':
          cmp = a.item.protocol.localeCompare(b.item.protocol, 'en', { sensitivity: 'base' })
          break
        case 'port':
          cmp = getInboundEffectivePort(a.item) - getInboundEffectivePort(b.item)
          break
        case 'access_log':
          cmp = Number(Boolean(a.item.access_log)) - Number(Boolean(b.item.access_log))
          break
        case 'enabled':
          cmp = Number(Boolean(a.item.enabled)) - Number(Boolean(b.item.enabled))
          break
      }
      if (cmp !== 0) return cmp * mul
      return a.idx - b.idx
    })
    .map((entry) => entry.item)
}

/**
 * 将 Agent 运行期 `bind: address already in use` 错误翻译为易懂中文，原文保留供悬停提示（INBSORT-D.7）。
 */
export function formatBindErrorMessage(
  rawError: string | null | undefined,
  fallbackPort?: number,
): { friendly: string; raw: string; translated: boolean } {
  const raw = (rawError ?? '').trim()
  if (!raw) return { friendly: '', raw: '', translated: false }
  if (!/address already in use/i.test(raw)) {
    return { friendly: raw, raw, translated: false }
  }
  const m = raw.match(/:(\d{1,5})(?:[^\d]|$)/)
  const port = m ? Number(m[1]) : fallbackPort
  if (port && Number.isInteger(port) && port >= 1 && port <= 65535) {
    return {
      friendly: `端口 ${port} 已被服务器上的其他程序占用`,
      raw,
      translated: true,
    }
  }
  return {
    friendly: '所选端口已被服务器上的其他程序占用',
    raw,
    translated: true,
  }
}

export const FORWARD_CONN_TOOLTIP = '这是经过中转服务器的同一次访问，落地服务器另有一条'

const FWD_CONN_TAG_RE = /^fwd-(\d+)(?:-(\d+))?$/

/** 精确解析转发连接标签 `fwd-<id>` 或 `fwd-<id>-<offset>`（INBSORT-E）。 */
export function matchForwardConnTag(
  tag: string,
): { forwardId: number; offset: number | null } | null {
  const m = FWD_CONN_TAG_RE.exec(tag)
  if (!m) return null
  const forwardId = Number(m[1])
  if (!Number.isInteger(forwardId) || forwardId <= 0) return null
  const offset = m[2] !== undefined ? Number(m[2]) : null
  return { forwardId, offset }
}

/** 统一格式化实时连接的用户列：转发连接优先使用主控反查的 resolved_user_id，否则显示「转发流量」，不显示「用户 #0」。 */
export function formatConnUserDisplay(
  conn: { user_id: number; is_forward?: boolean; resolved_user_id?: number },
  userNameMap: Map<number, string>,
): string {
  if (conn.is_forward) {
    if (conn.resolved_user_id && conn.resolved_user_id > 0) {
      return userNameMap.get(conn.resolved_user_id) ?? `用户 #${conn.resolved_user_id}`
    }
    return '转发流量'
  }
  if (conn.user_id <= 0) {
    return '转发流量'
  }
  return userNameMap.get(conn.user_id) ?? `用户 #${conn.user_id}`
}

/** 判断一条节点连接是否属于指定转发（兼容单端口 fwd-<id> 与端口段 fwd-<id>-<offset>）。 */
export function matchesForwardDetailConn(
  conn: { inbound_tag: string; forward_id?: number },
  fwd: { id: number; tag: string },
): boolean {
  if (conn.forward_id && conn.forward_id > 0) {
    return conn.forward_id === fwd.id
  }
  const parsed = matchForwardConnTag(conn.inbound_tag)
  if (parsed) {
    return parsed.forwardId === fwd.id
  }
  return conn.inbound_tag === fwd.tag
}
