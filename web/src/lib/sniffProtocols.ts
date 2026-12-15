export type SniffProtocolValue = 'bittorrent' | 'tls' | 'http' | 'quic'

export interface SniffProtocolMeta {
  value: SniffProtocolValue
  label: string
  description: string
}

export const DEFAULT_SNIFF_PROTOCOL: SniffProtocolValue = 'bittorrent'

export const SNIFF_PROTOCOLS: readonly SniffProtocolMeta[] = [
  {
    value: 'bittorrent',
    label: 'BitTorrent',
    description: 'P2P 下载，含 uTP / DHT',
  },
  {
    value: 'tls',
    label: 'TLS',
    description: 'HTTPS 等加密连接',
  },
  {
    value: 'http',
    label: 'HTTP',
    description: '明文网页',
  },
  {
    value: 'quic',
    label: 'QUIC',
    description: 'HTTP/3，UDP',
  },
] as const

const SNIFF_PROTOCOL_BY_VALUE: Readonly<Record<string, SniffProtocolMeta>> = Object.fromEntries(
  SNIFF_PROTOCOLS.map((item) => [item.value, item]),
)

/**
 * 将输入的协议值按去空白+小写归一化；命中受支持的 4 个值返回规范小写，否则返回 null。
 */
export function normalizeSniffProtocol(raw?: string | null): SniffProtocolValue | null {
  const key = (raw ?? '').trim().toLowerCase()
  const hit = SNIFF_PROTOCOL_BY_VALUE[key]
  return hit ? hit.value : null
}

export function isValidSniffProtocol(raw?: string | null): boolean {
  return normalizeSniffProtocol(raw) !== null
}

/**
 * 将协议值格式化为统一展示名（BitTorrent / TLS / HTTP / QUIC）；
 * 未知非空值回退为大写（用于访问记录等场景），空值返回空串。
 */
export function formatSniffProtocol(raw?: string | null): string {
  const trimmed = (raw ?? '').trim()
  if (!trimmed) return ''
  const hit = SNIFF_PROTOCOL_BY_VALUE[trimmed.toLowerCase()]
  if (hit) return hit.label
  return trimmed.toUpperCase()
}

/**
 * 格式化访问规则列表/卡片中的协议匹配模式：
 * 已知协议显示规范中文/展示名，未知历史值显示「未知值：xxx」。
 */
export function formatSniffProtocolRuleValue(raw?: string | null): string {
  const trimmed = (raw ?? '').trim()
  if (!trimmed) return ''
  const hit = SNIFF_PROTOCOL_BY_VALUE[trimmed.toLowerCase()]
  if (hit) return hit.label
  return `未知值：${trimmed}`
}

/**
 * 访问规则表单切换匹配类型时计算新的匹配模式值：
 * - 切到 protocol：若原值可归一化为合法协议则保留规范值，否则重置为 bittorrent；
 * - 从 protocol 切到其他类型：清空；
 * - 其他类型间切换：保持原值。
 */
export function resolvePatternOnMatchTypeChange(
  prevType: string,
  nextType: string,
  prevPattern: string,
): string {
  if (prevType === nextType) return prevPattern
  if (nextType === 'protocol') {
    return normalizeSniffProtocol(prevPattern) ?? DEFAULT_SNIFF_PROTOCOL
  }
  if (prevType === 'protocol') {
    return ''
  }
  return prevPattern
}
