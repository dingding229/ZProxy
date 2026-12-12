/** 仅允许安全的 http:/https: 外链，拒绝 javascript:/data:/vbscript: 等危险协议。 */
export function safeHttpHref(raw?: string | null): string | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (!trimmed) return null
  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.href
    }
    return null
  } catch {
    return null
  }
}
