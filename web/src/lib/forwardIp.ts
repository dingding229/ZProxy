export const CAP_FORWARD_SEND_THROUGH = 'forward.send_through.v1'
export const CUSTOM_IP_SENTINEL = '__custom__'

export interface LocalAddrLike {
  ip: string
  iface?: string
  family?: string
  scope?: string
}

export interface NodeAddrContext {
  reported_ipv4?: string
  reported_ipv6?: string
  local_addrs?: LocalAddrLike[]
  local_addrs_stale?: boolean
  capabilities?: string[]
}

export interface NodeEgressCandidate {
  ip: string
  family: string
  iface: string
  scope: string
  source: 'reported' | 'local'
}

export function formatLocalAddrLabel(addr: LocalAddrLike): string {
  const fam = addr.family === 'ipv6' ? 'IPv6' : addr.family === 'ipv4' ? 'IPv4' : ''
  const scope = addr.scope === 'public' ? '公网' : addr.scope === 'private' ? '私网' : ''
  const parts = [fam, addr.iface?.trim() || '', scope].filter(Boolean)
  return parts.length > 0 ? `${addr.ip} (${parts.join(' · ')})` : addr.ip
}

export function parseEgressIPList(raw?: string | null): string[] {
  if (!raw) return []
  const seen = new Set<string>()
  const out: string[] = []
  for (const part of raw.split(/[\s,，;；]+/)) {
    const ip = part.trim()
    if (!ip || seen.has(ip)) continue
    seen.add(ip)
    out.push(ip)
  }
  return out
}

export function joinEgressIPList(ips: readonly string[]): string {
  const seen = new Set<string>()
  const out: string[] = []
  for (const raw of ips) {
    const ip = raw.trim()
    if (!ip || seen.has(ip)) continue
    seen.add(ip)
    out.push(ip)
  }
  return out.join(', ')
}

export function buildNodeEgressCandidates(node?: NodeAddrContext | null): NodeEgressCandidate[] {
  if (!node) return []
  const seen = new Set<string>()
  const out: NodeEgressCandidate[] = []

  const addReported = (ip: string | undefined, family: 'ipv4' | 'ipv6') => {
    const v = (ip ?? '').trim()
    if (!v || seen.has(v)) return
    seen.add(v)
    out.push({ ip: v, family, iface: '', scope: 'public', source: 'reported' })
  }

  addReported(node.reported_ipv4, 'ipv4')
  addReported(node.reported_ipv6, 'ipv6')

  for (const addr of node.local_addrs ?? []) {
    const v = (addr.ip ?? '').trim()
    if (!v || seen.has(v)) continue
    seen.add(v)
    out.push({
      ip: v,
      family: addr.family || (v.includes(':') ? 'ipv6' : 'ipv4'),
      iface: addr.iface?.trim() || '',
      scope: addr.scope || '',
      source: 'local',
    })
  }
  return out
}

export function nodeSupportsForwardSendThrough(node?: NodeAddrContext | null): boolean {
  return Boolean(node?.capabilities?.includes(CAP_FORWARD_SEND_THROUGH))
}

/**
 * 切换所属节点时清理不适用于新节点的入口/出口 IP（参考 B13）：
 * - listen：'' / '::' / '0.0.0.0' 保留；若在新节点 local_addrs 中保留，否则重置为 '::'
 * - sendThrough：'' 保留；若新节点支持能力且 IP 在新节点 local_addrs 中保留，否则清空
 */
export function reconcileForwardIPsOnNodeChange(
  prevListen: string,
  prevSendThrough: string,
  nextNode?: NodeAddrContext | null,
): { listen: string; sendThrough: string } {
  const addrSet = new Set((nextNode?.local_addrs ?? []).map((a) => a.ip.trim()).filter(Boolean))

  const curListen = prevListen.trim()
  let nextListen = '::'
  if (curListen === '' || curListen === '::' || curListen === '0.0.0.0') {
    nextListen = curListen || '::'
  } else if (addrSet.has(curListen)) {
    nextListen = curListen
  }

  const curST = prevSendThrough.trim()
  let nextST = ''
  if (curST !== '' && nodeSupportsForwardSendThrough(nextNode) && addrSet.has(curST)) {
    nextST = curST
  }

  return { listen: nextListen, sendThrough: nextST }
}

export function isExplicitListenIP(listen?: string | null): boolean {
  const v = (listen ?? '').trim()
  return v !== '' && v !== '::'
}

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/

export function isValidIPLiteral(raw: string): boolean {
  const s = raw.trim()
  if (!s) return false
  const m = IPV4_RE.exec(s)
  if (m) {
    return [m[1], m[2], m[3], m[4]].every((part) => {
      if (part.length > 1 && part.startsWith('0')) return false
      const n = Number(part)
      return n >= 0 && n <= 255
    })
  }
  // Basic IPv6 structural check (server performs authoritative netip.ParseAddr validation)
  if (!s.includes(':') || /[^0-9a-fA-F:.]/.test(s)) return false
  const doubleColons = s.split('::')
  if (doubleColons.length > 2) return false
  const groups = s.split(':').filter((g) => g.length > 0)
  if (groups.length === 0 || groups.length > 8) return false
  return groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g) || IPV4_RE.test(g))
}
