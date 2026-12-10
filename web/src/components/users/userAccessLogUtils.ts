import { toast } from 'sonner'
import { copyText } from '@/lib/clipboard'
import { fmtDuration, fmtTime } from '@/lib/format'

export function fmtAccessTime(unixSec: number): string {
  if (!unixSec || unixSec <= 0) return '—'
  return `${fmtTime(unixSec, 'md')} ${fmtTime(unixSec, 'hm')}`
}

export function fmtDurationMs(ms: number): string {
  if (!ms || ms < 0) return '—'
  if (ms < 1000) return `${ms}ms`
  return fmtDuration(Math.round(ms / 1000))
}

export function toDatetimeLocalValue(unixSec: number): string {
  const d = new Date(unixSec * 1000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export function parseDatetimeLocal(val: string): number {
  if (!val) return 0
  const ms = Date.parse(val)
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : 0
}

export function parseSourceAddress(raw: string): { host: string; port: string } {
  const s = raw.trim()
  if (!s) return { host: '', port: '' }
  if (s.startsWith('[')) {
    const closeIdx = s.indexOf(']')
    if (closeIdx > 1) {
      const host = s.slice(1, closeIdx)
      const rest = s.slice(closeIdx + 1)
      const port = rest.startsWith(':') ? rest.slice(1) : ''
      return { host, port }
    }
  }
  const firstColon = s.indexOf(':')
  const lastColon = s.lastIndexOf(':')
  if (firstColon > 0 && firstColon === lastColon) {
    return { host: s.slice(0, lastColon), port: s.slice(lastColon + 1) }
  }
  return { host: s, port: '' }
}

export function copyAccessField(value: string, label: string) {
  if (!value) return
  void copyText(value).then((ok) => {
    if (ok) toast.success(`已复制${label}`)
    else toast.error('复制失败，请手动选中复制')
  })
}
