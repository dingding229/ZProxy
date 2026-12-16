import { toast } from 'sonner'
import type { NodeItem } from '@/api/nodes'
import type { Forward } from '@/api/types'
import { copyText } from '@/lib/clipboard'
import { fmtDuration, fmtTime } from '@/lib/format'

export const SNELL_EMPTY_SOURCE_HINT =
  'Snell 同时有多个来源 IP 无法确定归属，或由旧版 Agent/历史记录产生（需要 Agent 1.0.4+）'

export function normalizeAccessIP(raw: string): string {
  let s = raw.trim().toLowerCase()
  if (!s) return ''
  if (s.startsWith('[') && s.endsWith(']')) {
    s = s.slice(1, -1)
  }
  if (s.startsWith('::ffff:')) {
    s = s.slice('::ffff:'.length)
  }
  return s
}

export function isPrivateOrLinkLocalIP(raw: string): boolean {
  const ip = normalizeAccessIP(raw)
  if (!ip) return false
  if (ip === 'localhost' || ip === '::1' || ip === '::' || ip === '0.0.0.0') return true
  const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
  if (v4) {
    const a = Number(v4[1])
    const b = Number(v4[2])
    if (a === 10 || a === 127 || a === 0) return true
    if (a === 172 && b >= 16 && b <= 31) return true
    if (a === 192 && b === 168) return true
    if (a === 100 && b >= 64 && b <= 127) return true
    if (a === 169 && b === 254) return true
    return false
  }
  if (ip.includes(':')) {
    const firstHex = ip.split(':')[0] || ''
    const firstWord = Number.parseInt(firstHex, 16)
    if (!Number.isNaN(firstWord)) {
      if ((firstWord & 0xfe00) === 0xfc00) return true // fc00::/7 (ULA)
      if ((firstWord & 0xffc0) === 0xfe80) return true // fe80::/10 (link-local)
    }
  }
  return false
}

function forwardUsesPrivateTarget(f: Forward, targetNode?: NodeItem): boolean {
  if (f.relay_target_host && isPrivateOrLinkLocalIP(parseSourceAddress(f.relay_target_host).host)) {
    return true
  }
  if (f.send_through && isPrivateOrLinkLocalIP(parseSourceAddress(f.send_through).host)) {
    return true
  }
  for (const t of f.targets ?? []) {
    if (t.addr && isPrivateOrLinkLocalIP(parseSourceAddress(t.addr).host)) {
      return true
    }
  }
  if (!f.relay_target_host && (!f.targets || f.targets.length === 0) && targetNode) {
    const host = targetNode.relay_address || targetNode.address
    if (host && isPrivateOrLinkLocalIP(parseSourceAddress(host).host)) {
      return true
    }
  }
  return false
}

// buildRelayIPByTargetNode 构造 targetNodeId -> (relayIP -> relayNodeName) 映射：
// 仅包含存在「启用中的直连落地转发（多跳仅取最后一跳）」指向 targetNodeId 的转发节点 IP；
// 本机地址（local_addrs）里的私网/CGNAT/链路本地地址不纳入，除非该转发目标本身走私网地址连向目标节点。
export function buildRelayIPByTargetNode(
  nodes: NodeItem[],
  forwards: Forward[],
): Map<number, Map<string, string>> {
  const byTarget = new Map<number, Map<string, string>>()
  if (nodes.length === 0 || forwards.length === 0) return byTarget

  const nodeById = new Map<number, NodeItem>()
  for (const n of nodes) nodeById.set(n.id, n)

  const addIP = (dst: Map<string, string>, raw: string | undefined | null, name: string, allowPrivate: boolean) => {
    if (!raw) return
    const ip = normalizeAccessIP(raw)
    if (!ip || ip === '127.0.0.1' || ip === '::1' || ip === 'localhost' || ip === '0.0.0.0' || ip === '::') return
    if (!allowPrivate && isPrivateOrLinkLocalIP(ip)) return
    if (!dst.has(ip)) dst.set(ip, name)
  }

  for (const f of forwards) {
    if (!f.enabled || !f.relay_inbound_id || !f.relay_inbound) continue
    const targetNodeId = f.relay_inbound.node_id
    if (!targetNodeId || !f.node_id || f.node_id === targetNodeId) continue
    const relayNode = nodeById.get(f.node_id)
    if (!relayNode) continue
    const targetNode = nodeById.get(targetNodeId)
    const allowPrivateLocal = forwardUsesPrivateTarget(f, targetNode)

    let dst = byTarget.get(targetNodeId)
    if (!dst) {
      dst = new Map<string, string>()
      byTarget.set(targetNodeId, dst)
    }
    const label = relayNode.name || `服务器 #${relayNode.id}`
    addIP(dst, f.send_through, label, true)
    addIP(dst, relayNode.reported_ipv4, label, true)
    addIP(dst, relayNode.reported_ipv6, label, true)
    addIP(dst, relayNode.address, label, true)
    addIP(dst, relayNode.relay_address, label, true)
    addIP(dst, relayNode.agent_remote_ip, label, true)
    addIP(dst, relayNode.status?.public_ipv4, label, true)
    addIP(dst, relayNode.status?.public_ipv6, label, true)
    if (relayNode.egress_ips) {
      for (const tok of relayNode.egress_ips.split(/[\s,]+/)) {
        addIP(dst, tok, label, true)
      }
    }
    if (relayNode.local_addrs) {
      for (const la of relayNode.local_addrs) {
        addIP(dst, la.ip, label, allowPrivateLocal)
      }
    }
  }
  return byTarget
}

export function fmtAccessTime(unixSec: number): string {
  if (!unixSec || unixSec <= 0) return '—'
  return `${fmtTime(unixSec, 'md')} ${fmtTime(unixSec, 'hm')}`
}

export function fmtDurationMs(ms: number): string {
  if (!ms || ms < 0) return '—'
  if (ms < 1000) return `${ms}ms`
  return fmtDuration(Math.round(ms / 1000))
}

export function toDatetimeLocalValue(unixSec: number): string {
  const d = new Date(unixSec * 1000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export function parseDatetimeLocal(val: string): number {
  if (!val) return 0
  const ms = Date.parse(val)
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : 0
}

export function parseSourceAddress(raw: string): { host: string; port: string } {
  const s = raw.trim()
  if (!s) return { host: '', port: '' }
  if (s.startsWith('[')) {
    const closeIdx = s.indexOf(']')
    if (closeIdx > 1) {
      const host = s.slice(1, closeIdx)
      const rest = s.slice(closeIdx + 1)
      const port = rest.startsWith(':') ? rest.slice(1) : ''
      return { host, port }
    }
  }
  const firstColon = s.indexOf(':')
  const lastColon = s.lastIndexOf(':')
  if (firstColon > 0 && firstColon === lastColon) {
    return { host: s.slice(0, lastColon), port: s.slice(lastColon + 1) }
  }
  return { host: s, port: '' }
}

export function copyAccessField(value: string, label: string) {
  if (!value) return
  void copyText(value).then((ok) => {
    if (ok) toast.success(`已复制${label}`)
    else toast.error('复制失败，请手动选中复制')
  })
}
