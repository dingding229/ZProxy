/** 严格判断字符串是否为合法 IPv4 或 IPv6 字面量，避免将 abc.de、cafe.be 等纯十六进制域名误判为 IP。 */
export function isIPLiteral(raw: string): boolean {
  const s = raw.trim()
  if (!s) return false

  // IPv4: 4 段 0-255 十进制整数
  if (!s.includes(':')) {
    const parts = s.split('.')
    if (parts.length !== 4) return false
    return parts.every((p) => {
      if (!/^\d{1,3}$/.test(p)) return false
      if (p.length > 1 && p.startsWith('0')) return false
      const n = Number(p)
      return n >= 0 && n <= 255
    })
  }

  // IPv6: 必须包含冒号，仅允许十六进制、冒号与可选末尾 IPv4（如 ::ffff:192.0.2.1）
  const bare = s.startsWith('[') && s.endsWith(']') ? s.slice(1, -1) : s
  if (!bare.includes(':') || !/^[\da-fA-F:.]+$/.test(bare)) return false
  const doubleColons = bare.split('::')
  if (doubleColons.length > 2) return false
  const left = doubleColons[0] ? doubleColons[0].split(':') : []
  const right = doubleColons.length === 2 && doubleColons[1] ? doubleColons[1].split(':') : []

  const checkGroup = (g: string) => /^[0-9a-fA-F]{1,4}$/.test(g)
  const checkIPv4Tail = (g: string) => g.includes('.') && isIPLiteral(g)

  let groupCount = 0
  for (const g of left) {
    if (!checkGroup(g)) return false
    groupCount += 1
  }
  for (let i = 0; i < right.length; i++) {
    const g = right[i]
    if (i === right.length - 1 && checkIPv4Tail(g)) {
      groupCount += 2
    } else if (checkGroup(g)) {
      groupCount += 1
    } else {
      return false
    }
  }
  if (doubleColons.length === 1) {
    // 无 :: 时：若是末尾带 IPv4，left 最后一个元素可能是 IPv4
    if (left.length > 0 && checkIPv4Tail(left[left.length - 1])) {
      return left.slice(0, -1).every(checkGroup) && left.length - 1 + 2 === 8
    }
    return groupCount === 8
  }
  return groupCount < 8
}
