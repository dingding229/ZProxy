/**
 * Client-side helpers for IP / CIDR validation, parsing, and formatting
 * used by the IP blocking UI.
 */

export const MAX_IP_BLOCK_BATCH = 500

export function isValidIPv4(ip: string): boolean {
  const parts = ip.split('.')
  if (parts.length !== 4) return false
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return false
    const n = Number(part)
    if (n < 0 || n > 255) return false
  }
  return true
}

export function isValidIPv6(ip: string): boolean {
  if (!ip || ip.includes(':::')) return false
  const doubleColonParts = ip.split('::')
  if (doubleColonParts.length > 2) return false

  const parseGroups = (seg: string, allowIPv4Tail: boolean): number | null => {
    if (seg === '') return 0
    const parts = seg.split(':')
    let count = 0
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i]
      if (allowIPv4Tail && i === parts.length - 1 && p.includes('.')) {
        if (!isValidIPv4(p)) return null
        count += 2
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(p)) return null
        count += 1
      }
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

export type IPBlockValidationResult =
  | { valid: true; normalized: string }
  | { valid: false; reason: string }

export function validateIPBlockEntry(raw: string): IPBlockValidationResult {
  const trimmed = raw.trim()
  if (!trimmed) {
    return { valid: false, reason: '不能为空' }
  }

  const slashIdx = trimmed.indexOf('/')
  const hasMask = slashIdx !== -1
  const ipPart = hasMask ? trimmed.slice(0, slashIdx).trim() : trimmed
  const maskPart = hasMask ? trimmed.slice(slashIdx + 1).trim() : ''

  if (hasMask && (maskPart === '' || !/^\d{1,3}$/.test(maskPart))) {
    return { valid: false, reason: 'CIDR 掩码格式无效' }
  }

  if (isValidIPv4(ipPart)) {
    if (hasMask) {
      const mask = Number(maskPart)
      if (mask < 0 || mask > 32) {
        return { valid: false, reason: 'IPv4 掩码须在 8–32 之间' }
      }
      if (mask === 0) {
        return { valid: false, reason: '禁止屏蔽 0.0.0.0/0（全网段）' }
      }
      if (mask < 8) {
        return { valid: false, reason: 'IPv4 网段掩码不能小于 /8' }
      }
      return { valid: true, normalized: `${ipPart}/${mask}` }
    }
    return { valid: true, normalized: ipPart }
  }

  if (isValidIPv6(ipPart)) {
    if (hasMask) {
      const mask = Number(maskPart)
      if (mask < 0 || mask > 128) {
        return { valid: false, reason: 'IPv6 掩码须在 16–128 之间' }
      }
      if (mask === 0) {
        return { valid: false, reason: '禁止屏蔽 ::/0（全网段）' }
      }
      if (mask < 16) {
        return { valid: false, reason: 'IPv6 网段掩码不能小于 /16' }
      }
      return { valid: true, normalized: `${ipPart}/${mask}` }
    }
    return { valid: true, normalized: ipPart }
  }

  return { valid: false, reason: '不是合法的 IPv4 / IPv6 或 CIDR' }
}

export interface ParsedIPBlockLines {
  valid: string[]
  invalid: Array<{ line: number; raw: string; reason: string }>
  totalNonEmpty: number
}

export function parseIPBlockLines(text: string): ParsedIPBlockLines {
  const lines = text.split(/\r?\n/)
  const valid: string[] = []
  const seen = new Set<string>()
  const invalid: Array<{ line: number; raw: string; reason: string }> = []
  let totalNonEmpty = 0

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim()
    if (!raw) continue
    totalNonEmpty += 1
    const res = validateIPBlockEntry(raw)
    if (res.valid) {
      if (!seen.has(res.normalized)) {
        seen.add(res.normalized)
        valid.push(res.normalized)
      }
    } else {
      invalid.push({ line: i + 1, raw, reason: res.reason })
    }
  }

  return { valid, invalid, totalNonEmpty }
}

/**
 * Strip optional port from source addresses like "1.2.3.4:5678", "[2001:db8::1]:5678",
 * or bare IP strings. Returns empty string if input is empty.
 */
export function extractIPHost(raw: string | null | undefined): string {
  const s = (raw ?? '').trim()
  if (!s) return ''
  if (s.startsWith('[')) {
    const end = s.indexOf(']')
    if (end > 1) return s.slice(1, end)
  }
  const firstColon = s.indexOf(':')
  const lastColon = s.lastIndexOf(':')
  if (firstColon !== -1 && firstColon === lastColon) {
    // IPv4:port
    return s.slice(0, firstColon)
  }
  return s
}

/**
 * Extract the plain IP address part from a CIDR prefix for geo lookup (e.g. "1.2.3.4/32" -> "1.2.3.4").
 */
export function stripCIDRMask(prefix: string): string {
  const idx = prefix.indexOf('/')
  return idx === -1 ? prefix.trim() : prefix.slice(0, idx).trim()
}

/**
 * Format an IP / CIDR for display: strip `/32` for single IPv4 and `/128` for single IPv6,
 * preserving other CIDR prefix lengths (e.g. `/24`, `/64`).
 */
export function formatDisplayPrefix(prefix: string): string {
  const s = prefix.trim()
  if (s.endsWith('/32')) {
    const ip = s.slice(0, -3)
    if (isValidIPv4(ip)) return ip
  }
  if (s.endsWith('/128')) {
    const ip = s.slice(0, -4)
    if (isValidIPv6(ip)) return ip
  }
  return s
}

/**
 * Format remaining block duration relative to nowSec (Unix seconds).
 */
export function formatRemainingTime(
  expiresAt: number,
  nowSec: number,
): { label: string; expired: boolean; permanent: boolean } {
  if (!expiresAt || expiresAt <= 0) {
    return { label: '永久', expired: false, permanent: true }
  }
  const diff = expiresAt - nowSec
  if (diff <= 0) {
    return { label: '已过期', expired: true, permanent: false }
  }
  if (diff < 60) {
    return { label: '< 1 分钟', expired: false, permanent: false }
  }
  const mins = Math.floor(diff / 60)
  if (mins < 60) {
    return { label: `${mins} 分钟`, expired: false, permanent: false }
  }
  const hours = Math.floor(mins / 60)
  const remMins = mins % 60
  if (hours < 24) {
    return {
      label: remMins > 0 ? `${hours} 小时 ${remMins} 分` : `${hours} 小时`,
      expired: false,
      permanent: false,
    }
  }
  const days = Math.floor(hours / 24)
  const remHours = hours % 24
  return {
    label: remHours > 0 ? `${days} 天 ${remHours} 小时` : `${days} 天`,
    expired: false,
    permanent: false,
  }
}
