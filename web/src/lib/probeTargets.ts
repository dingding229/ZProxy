export interface ProbeTargetDraftRow {
  id: string
  name: string
  host: string
  port: string
}

export interface ParsedProbeTargetLine {
  name: string
  host: string
  port: string
  hasExplicitPort: boolean
}

export interface ProbeHostValidation {
  ok: boolean
  canonicalHost: string
  isIPv6: boolean
  error: string
}

export interface ValidateProbeTargetRowsResult {
  valid: boolean
  rowErrors: Record<string, string>
  payload: Array<{ name: string; addr: string }>
}

export const MAX_PROBE_TARGETS = 64

// 与主控 utf8.RuneCountInString 一致，按 Unicode 码点而非 UTF-16 代码单元计数。
export function probeNameTooLong(name: string): boolean {
  return Array.from(name).length > 128
}

/** 校验严格 IPv4（4 段十进制 0–255，不允许前导零如 01.2.3.4，与 Go netip.ParseAddr 一致） */
export function isValidIPv4(raw: string): boolean {
  const parts = raw.split('.')
  if (parts.length !== 4) return false
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return false
    const n = Number(part)
    if (n < 0 || n > 255) return false
  }
  return true
}

/**
 * 解析并规范化 IPv6（RFC 5952）：
 * - 合法 IPv6 返回小写零压缩格式（如 2001:0db8::0001 -> 2001:db8::1）
 * - IPv4-mapped IPv6（::ffff:198.51.100.10）解包返回 IPv4，与后端 netip.Addr.Unmap() 一致
 * - 非法返回 null
 */
export function normalizeIPv6(raw: string): { canonical: string; isIPv6: boolean } | null {
  let s = raw.trim()
  if (s.startsWith('[') && s.endsWith(']')) {
    s = s.slice(1, -1)
  }
  if (!s || !s.includes(':') || s.includes('%') || /\s/.test(s)) return null

  // 检查是否包含多于一个 "::"
  const doubleColonParts = s.split('::')
  if (doubleColonParts.length > 2) return null

  const parseGroups = (segment: string): number[] | null => {
    if (segment === '') return []
    const tokens = segment.split(':')
    const out: number[] = []
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]
      if (!tok) return null
      if (tok.includes('.')) {
        // 仅允许末尾出现嵌入 IPv4
        if (i !== tokens.length - 1 || !isValidIPv4(tok)) return null
        const octets = tok.split('.').map(Number)
        out.push((octets[0] << 8) | octets[1])
        out.push((octets[2] << 8) | octets[3])
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null
        out.push(parseInt(tok, 16))
      }
    }
    return out
  }

  let groups: number[]
  if (doubleColonParts.length === 2) {
    const left = parseGroups(doubleColonParts[0])
    const right = parseGroups(doubleColonParts[1])
    if (!left || !right) return null
    const missing = 8 - (left.length + right.length)
    if (missing < 1) return null
    groups = [...left, ...new Array<number>(missing).fill(0), ...right]
  } else {
    const all = parseGroups(s)
    if (!all || all.length !== 8) return null
    groups = all
  }

  // IPv4-mapped IPv6: ::ffff:a.b.c.d -> 解包为 IPv4
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const a = (groups[6] >> 8) & 0xff
    const b = groups[6] & 0xff
    const c = (groups[7] >> 8) & 0xff
    const d = groups[7] & 0xff
    return { canonical: `${a}.${b}.${c}.${d}`, isIPv6: false }
  }

  // 寻找最长连续全 0 段（长度 >= 2 才压缩）
  let bestStart = -1
  let bestLen = 0
  let curStart = -1
  let curLen = 0
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i
      curLen++
      if (curLen > bestLen) {
        bestStart = curStart
        bestLen = curLen
      }
    } else {
      curStart = -1
      curLen = 0
    }
  }

  if (bestLen < 2) {
    return { canonical: groups.map((g) => g.toString(16)).join(':'), isIPv6: true }
  }

  const head = groups.slice(0, bestStart).map((g) => g.toString(16)).join(':')
  const tail = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(':')
  return { canonical: `${head}::${tail}`, isIPv6: true }
}

function isValidHostname(host: string): boolean {
  if (!host || host.length > 253) return false
  if (/[:/\\?#%\s]/.test(host)) return false
  if (host.startsWith('.') || host.endsWith('.') || host.includes('..')) return false
  const labels = host.split('.')
  let allDigits = true
  for (const label of labels) {
    if (!label || label.length > 63) return false
    if (label.startsWith('-') || label.endsWith('-')) return false
    if (!/^[a-zA-Z0-9-]+$/.test(label)) return false
    if (!/^\d+$/.test(label)) allDigits = false
  }
  if (allDigits) return false
  return true
}

/** 校验主机地址（域名、IPv4 或 IPv6），返回规范化主机与是否为 IPv6 */
export function validateProbeHost(raw: string): ProbeHostValidation {
  const trimmed = raw.trim()
  if (!trimmed) {
    return { ok: false, canonicalHost: '', isIPv6: false, error: '请输入目标地址' }
  }
  if (/\s/.test(trimmed)) {
    return { ok: false, canonicalHost: '', isIPv6: false, error: '目标地址不能包含空格' }
  }
  if (trimmed.includes('://') || /[/\\?#%]/.test(trimmed)) {
    return { ok: false, canonicalHost: '', isIPv6: false, error: '仅支持填写域名或 IP，不要包含协议头或路径' }
  }

  const unbracketed =
    trimmed.startsWith('[') && trimmed.endsWith(']') ? trimmed.slice(1, -1) : trimmed

  if (isValidIPv4(unbracketed)) {
    return { ok: true, canonicalHost: unbracketed, isIPv6: false, error: '' }
  }
  if (unbracketed.includes(':')) {
    const v6 = normalizeIPv6(unbracketed)
    if (v6) {
      return { ok: true, canonicalHost: v6.canonical, isIPv6: v6.isIPv6, error: '' }
    }
    return { ok: false, canonicalHost: '', isIPv6: false, error: 'IPv6 地址格式不正确' }
  }
  if (isValidHostname(unbracketed)) {
    return { ok: true, canonicalHost: unbracketed.toLowerCase(), isIPv6: false, error: '' }
  }
  return { ok: false, canonicalHost: '', isIPv6: false, error: '请输入有效的域名、IPv4 或 IPv6 地址' }
}

/** 校验端口字符串（必填，1–65535 整数） */
export function validateProbePort(raw: string): { ok: true; port: number } | { ok: false; error: string } {
  const trimmed = raw.trim()
  if (!trimmed) {
    return { ok: false, error: '请填写端口（1–65535）' }
  }
  if (!/^\d+$/.test(trimmed)) {
    return { ok: false, error: '端口须为 1–65535 的整数' }
  }
  const n = Number(trimmed)
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    return { ok: false, error: '端口须为 1–65535 的整数' }
  }
  return { ok: true, port: n }
}

export function formatProbeAddr(canonicalHost: string, port: number, isIPv6: boolean): string {
  return isIPv6 ? `[${canonicalHost}]:${port}` : `${canonicalHost}:${port}`
}

/** 将已保存的 host:port / [IPv6]:port 拆成编辑框的 host 与 port */
export function splitProbeAddr(rawAddr: string): { host: string; port: string } {
  const trimmed = rawAddr.trim()
  if (!trimmed) return { host: '', port: '' }
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']')
    if (closeIdx > 0) {
      const host = trimmed.slice(1, closeIdx)
      const rest = trimmed.slice(closeIdx + 1)
      if (rest.startsWith(':')) {
        return { host, port: rest.slice(1) }
      }
      return { host, port: '' }
    }
  }
  const firstColon = trimmed.indexOf(':')
  const lastColon = trimmed.lastIndexOf(':')
  if (firstColon > 0 && firstColon === lastColon) {
    return {
      host: trimmed.slice(0, firstColon),
      port: trimmed.slice(firstColon + 1),
    }
  }
  // 裸 IPv6 或裸域名/IPv4
  return { host: trimmed, port: '' }
}

/** 将任意已保存的 host:port 规范化用于去重比较（域名不区分大小写，IPv6 规范化） */
export function canonicalizeProbeAddr(rawAddr: string): string {
  const { host, port } = splitProbeAddr(rawAddr)
  const h = validateProbeHost(host)
  const p = validateProbePort(port)
  if (h.ok && p.ok) {
    return formatProbeAddr(h.canonicalHost, p.port, h.isIPv6)
  }
  return rawAddr.trim().toLowerCase()
}

function splitEndpointToken(token: string): { host: string; port: string; hasExplicitPort: boolean } {
  const t = token.trim()
  if (t.startsWith('[')) {
    const closeIdx = t.indexOf(']')
    if (closeIdx > 0) {
      const host = t.slice(1, closeIdx).trim()
      const rest = t.slice(closeIdx + 1).trim()
      if (rest.startsWith(':')) {
        return { host, port: rest.slice(1).trim(), hasExplicitPort: true }
      }
      return { host, port: '', hasExplicitPort: false }
    }
  }
  const firstColon = t.indexOf(':')
  const lastColon = t.lastIndexOf(':')
  if (firstColon > 0 && firstColon === lastColon) {
    return {
      host: t.slice(0, firstColon).trim(),
      port: t.slice(firstColon + 1).trim(),
      hasExplicitPort: true,
    }
  }
  // 裸 IPv6（多个冒号）或裸域名/IPv4（无冒号）
  return { host: t, port: '', hasExplicitPort: false }
}

/**
 * 解析单行粘贴内容，支持：
 * - host:port
 * - [IPv6]:port
 * - 裸 IPv6 / 裸域名 / 裸 IPv4（端口留空）
 * - 名称 host:port（空格或 Tab 分隔，名称可含空格，取最后一段为地址）
 * - 名称,host:port（逗号分隔）
 * 空行返回 null。
 */
export function parseProbeTargetLine(line: string): ParsedProbeTargetLine | null {
  const trimmed = line.trim()
  if (!trimmed) return null

  let name = ''
  let endpointPart = trimmed

  // 优先识别「名称,地址」格式（支持英文逗号与中文逗号）
  const commaIdx = trimmed.search(/[,，]/)
  if (commaIdx !== -1) {
    name = trimmed.slice(0, commaIdx).trim()
    endpointPart = trimmed.slice(commaIdx + 1).trim()
  } else {
    const wsMatch = trimmed.match(/^(.+?)\s+(\S+)$/)
    if (wsMatch) {
      name = wsMatch[1].trim()
      endpointPart = wsMatch[2].trim()
    }
  }

  const { host, port, hasExplicitPort } = splitEndpointToken(endpointPart)
  return { name, host, port, hasExplicitPort }
}

/** 解析多行粘贴文本，自动忽略空行 */
export function parseProbeTargetPaste(text: string): ParsedProbeTargetLine[] {
  const out: ParsedProbeTargetLine[] = []
  for (const rawLine of text.split(/\r?\n/)) {
    const parsed = parseProbeTargetLine(rawLine)
    if (parsed) out.push(parsed)
  }
  return out
}

/** 逐行校验草稿列表（含行内重复、与已有目标重复）并返回规范化后的提交载荷 */
export function validateProbeTargetRows(
  rows: readonly ProbeTargetDraftRow[],
  existingAddrs: Iterable<string>,
): ValidateProbeTargetRowsResult {
  const existingSet = new Set<string>()
  for (const raw of existingAddrs) {
    if (raw.trim()) existingSet.add(canonicalizeProbeAddr(raw))
  }

  const rowErrors: Record<string, string> = {}
  const payload: Array<{ name: string; addr: string }> = []
  const seenInBatch = new Map<string, number>()

  for (let i = 0; i < rows.length; i++) {
    const row = rows[i]
    const hostRes = validateProbeHost(row.host)
    if (!hostRes.ok) {
      rowErrors[row.id] = hostRes.error
      continue
    }
    const portRes = validateProbePort(row.port)
    if (!portRes.ok) {
      rowErrors[row.id] = portRes.error
      continue
    }

    const finalName = row.name.trim() || hostRes.canonicalHost
    if (probeNameTooLong(finalName)) {
      rowErrors[row.id] = '名称长度不能超过 128 个字符'
      continue
    }

    const canonAddr = formatProbeAddr(hostRes.canonicalHost, portRes.port, hostRes.isIPv6)
    const prevIdx = seenInBatch.get(canonAddr)
    if (prevIdx !== undefined) {
      rowErrors[row.id] = `与第 ${prevIdx} 行地址重复（${canonAddr}）`
      continue
    }
    seenInBatch.set(canonAddr, i + 1)

    if (existingSet.has(canonAddr)) {
      rowErrors[row.id] = `该地址已存在于探测目标列表中（${canonAddr}）`
      continue
    }

    payload.push({ name: finalName, addr: canonAddr })
  }

  return {
    valid: rows.length > 0 && Object.keys(rowErrors).length === 0,
    rowErrors,
    payload,
  }
}
