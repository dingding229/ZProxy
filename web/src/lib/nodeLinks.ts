export type NodeLinkTarget = 'surge' | 'uri' | 'shadowrocket' | 'loon' | 'qx' | 'clash'

export interface NodeLinkTargetOption {
  value: NodeLinkTarget
  label: string
}

export const NODE_LINK_TARGETS: readonly NodeLinkTargetOption[] = [
  { value: 'surge', label: 'Surge' },
  { value: 'uri', label: '通用链接' },
  { value: 'shadowrocket', label: 'Shadowrocket' },
  { value: 'loon', label: 'Loon' },
  { value: 'qx', label: 'Quantumult X' },
  { value: 'clash', label: 'Clash / mihomo' },
] as const

export interface NodeLinkLike {
  name: string
  included: boolean
  reason?: string
  link?: string
}

export function supportsNodeLinkQR(target: string): boolean {
  return target === 'uri' || target === 'shadowrocket'
}

export function hasUsableNodeLink(node: NodeLinkLike): boolean {
  return Boolean(node.included && node.link && node.link.trim() !== '')
}

/**
 * 按节点名称过滤（大小写不敏感），并将当前格式不支持或无链接的节点排在最后，
 * 两组内部均保持原有顺序。
 */
export function filterAndSortNodeLinks<T extends NodeLinkLike>(
  nodes: readonly T[],
  query: string,
): T[] {
  const kw = query.trim().toLowerCase()
  const supported: T[] = []
  const unsupported: T[] = []

  for (const n of nodes) {
    if (kw && !n.name.toLowerCase().includes(kw)) {
      continue
    }
    if (hasUsableNodeLink(n)) {
      supported.push(n)
    } else {
      unsupported.push(n)
    }
  }
  return [...supported, ...unsupported]
}

/**
 * 汇总当前过滤结果中有 link 的行，每行一条。
 */
export function collectCopyableNodeLinks(nodes: readonly NodeLinkLike[]): {
  lines: string[]
  text: string
  count: number
} {
  const lines: string[] = []
  for (const n of nodes) {
    if (hasUsableNodeLink(n)) {
      lines.push(n.link!.trim())
    }
  }
  return {
    lines,
    text: lines.join('\n'),
    count: lines.length,
  }
}
