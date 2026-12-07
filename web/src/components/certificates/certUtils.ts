export function daysUntilExpiry(notAfterUnix: number): number {
  if (!notAfterUnix) return 0
  return Math.floor((notAfterUnix * 1000 - Date.now()) / 86_400_000)
}

export function fmtDateOnly(unixSec: number): string {
  if (!unixSec) return '—'
  const d = new Date(unixSec * 1000)
  const y = d.getFullYear()
  const m = String(d.getMonth() + 1).padStart(2, '0')
  const day = String(d.getDate()).padStart(2, '0')
  return `${y}-${m}-${day}`
}

export function parseDomainInput(raw: string): string[] {
  const parts = raw
    .split(/[\s,;，；]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  const seen = new Set<string>()
  const out: string[] = []
  for (const p of parts) {
    const lower = p.toLowerCase()
    if (!seen.has(lower)) {
      seen.add(lower)
      out.push(p)
    }
  }
  return out
}
