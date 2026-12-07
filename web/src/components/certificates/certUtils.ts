import { fmtDateYMD } from '@/components/common/dateRange'

export function daysUntilExpiry(notAfterUnix: number): number {
  if (!notAfterUnix) return 0
  return Math.floor((notAfterUnix * 1000 - Date.now()) / 86_400_000)
}

export const fmtDateOnly = fmtDateYMD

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
