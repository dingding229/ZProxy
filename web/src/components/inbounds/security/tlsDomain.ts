const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/

export function normalizeTlsDomain(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.$/, '')
}

export function isValidTlsDomain(raw: string): boolean {
  const s = normalizeTlsDomain(raw)
  if (!s || s.length > 253) return false
  if (s.includes('*') || s.includes(':') || IPV4_RE.test(s)) return false
  const labels = s.split('.')
  if (labels.length < 2) return false
  return labels.every((lbl) => LABEL_RE.test(lbl))
}

/**
 * 按 RFC 6125 规则判断证书域名列表是否覆盖目标域名：
 * - 大小写不敏感，忽略末尾根点；
 * - 精确匹配；
 * - 通配符仅匹配最左单级子域（*.example.com 匹配 hk.example.com，不匹配 a.b.example.com 与 example.com）。
 */
export function certCoversDomain(certDomains: readonly string[], target: string): boolean {
  const t = normalizeTlsDomain(target)
  if (!isValidTlsDomain(t)) return false
  for (const raw of certDomains) {
    const d = normalizeTlsDomain(raw)
    if (!d) continue
    if (d === t) return true
    if (d.startsWith('*.')) {
      const base = d.slice(2)
      if (!base.includes('.') || base.includes('*')) continue
      const suffix = `.${base}`
      if (t.endsWith(suffix)) {
        const prefix = t.slice(0, -suffix.length)
        if (prefix.length > 0 && !prefix.includes('.')) {
          return true
        }
      }
    }
  }
  return false
}

export function splitCertDomains(certDomains: readonly string[]): {
  exact: string[]
  wildcards: string[]
} {
  const exact: string[] = []
  const wildcards: string[] = []
  const seen = new Set<string>()
  for (const raw of certDomains) {
    const d = normalizeTlsDomain(raw)
    if (!d || seen.has(d)) continue
    seen.add(d)
    if (d.startsWith('*.')) {
      wildcards.push(d)
    } else if (isValidTlsDomain(d)) {
      exact.push(d)
    }
  }
  return { exact, wildcards }
}

export function hasOnlyWildcardDomains(certDomains: readonly string[]): boolean {
  const { exact, wildcards } = splitCertDomains(certDomains)
  return wildcards.length > 0 && exact.length === 0
}

/** 判断后端返回的错误文案是否应映射到 TLS 表单的「服务器域名（tls.serverName）」字段。 */
export function isTlsServerNameApiError(msg: string): boolean {
  return msg.includes('服务器域名') || msg.toLowerCase().includes('server_name')
}
