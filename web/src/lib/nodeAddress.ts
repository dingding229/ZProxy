export const NODE_ADDRESS_ERROR = '请输入合法的域名、IPv4 或 IPv6 地址'

function isValidIPv4(raw: string): boolean {
  const parts = raw.split('.')
  if (parts.length !== 4) return false
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false
    if (part.length > 1 && part.startsWith('0')) return false
    const n = Number(part)
    if (!Number.isInteger(n) || n < 0 || n > 255) return false
  }
  return true
}

function isValidIPv6(raw: string): boolean {
  if (!raw.includes(':') || raw.includes('%') || raw.includes('[') || raw.includes(']')) {
    return false
  }
  const doubleColonParts = raw.split('::')
  if (doubleColonParts.length > 2) return false

  const parseGroups = (segment: string, allowIPv4Tail: boolean): number | null => {
    if (segment === '') return 0
    const parts = segment.split(':')
    let count = 0
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i]
      if (allowIPv4Tail && i === parts.length - 1 && p.includes('.')) {
        if (!isValidIPv4(p)) return null
        count += 2
        continue
      }
      if (!/^[0-9a-fA-F]{1,4}$/.test(p)) return null
      count += 1
    }
    return count
  }

  if (doubleColonParts.length === 1) {
    const count = parseGroups(doubleColonParts[0], true)
    return count === 8
  }
  const left = parseGroups(doubleColonParts[0], false)
  const right = parseGroups(doubleColonParts[1], true)
  if (left === null || right === null) return false
  return left + right < 8
}

/**
 * 校验节点地址是否为合法 RFC 1123 主机名（允许单标签，如 Docker 服务名）、IPv4 或 IPv6。
 * 与后端 internal/master/server/nodes.go 的 isValidNodeAddress 规则保持一致。
 */
export function isValidRFC1123Host(raw: string): boolean {
  const addr = raw.trim()
  if (!addr || addr.length > 255) return false
  if (isValidIPv4(addr) || isValidIPv6(addr)) return true
  if (addr.length > 253) return false

  const labels = addr.split('.')
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) return false
    if (!/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label)) return false
  }
  const tld = labels[labels.length - 1]
  return !/^\d+$/.test(tld)
}

/**
 * 严格校验节点地址（前端表单用）：域名必须至少含一个点（或 localhost），或为合法 IPv4 / IPv6。
 * 用于拦截浏览器/密码管理器自动填充随机字符等误输入。
 */
export function isValidNodeAddress(raw: string): boolean {
  const addr = raw.trim()
  if (!isValidRFC1123Host(addr)) return false
  if (isValidIPv4(addr) || isValidIPv6(addr)) return true
  if (addr.toLowerCase() === 'localhost') return true
  return addr.includes('.')
}

/**
 * 判断 IP 是否为内网或回环地址（用于设置页检测是否经由反代/Docker 网关接入）。
 */
export function isPrivateOrLoopbackIP(raw: string): boolean {
  let ip = raw.trim().toLowerCase()
  if (!ip) return false
  if (ip.startsWith('::ffff:')) {
    ip = ip.slice('::ffff:'.length)
  }
  if (isValidIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number)
    if (a === 127) return true // 127.0.0.0/8 loopback
    if (a === 10) return true // 10.0.0.0/8 private
    if (a === 172 && b >= 16 && b <= 31) return true // 172.16.0.0/12 private
    if (a === 192 && b === 168) return true // 192.168.0.0/16 private
    if (a === 169 && b === 254) return true // 169.254.0.0/16 link-local
    if (a === 100 && b >= 64 && b <= 127) return true // 100.64.0.0/10 CGNAT
    return false
  }
  if (isValidIPv6(ip)) {
    if (ip === '::1') return true
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true // fc00::/7 ULA
    if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) {
      return true // fe80::/10 link-local
    }
  }
  return false
}
