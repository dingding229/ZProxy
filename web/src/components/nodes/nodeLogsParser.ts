export type LogSource = 'agent' | 'access'
export type ConnState =
  | 'idle'
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'offline'
  | 'paused_hidden'
  | 'error'

export interface ParsedLogLine {
  id: number
  raw: string
  ts: string
  level: string
  msg: string
  extra: Array<[string, string]>
  isJson: boolean
}

export const MAX_LINES = 500
export const DEFAULT_HISTORY_LINES = 200
export const HISTORY_LINE_OPTIONS = [200, 500, 1000] as const
export const HIDDEN_DISCONNECT_MS = 30_000
export const HANDSHAKE_TIMEOUT_MS = 12_000
export const DROPPED_RE = /\[dropped\s+(\d+)\s+lines?\]/i

function formatIsoShort(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso.slice(0, 19)
  const hh = String(d.getHours()).padStart(2, '0')
  const mm = String(d.getMinutes()).padStart(2, '0')
  const ss = String(d.getSeconds()).padStart(2, '0')
  const ms = String(d.getMilliseconds()).padStart(3, '0')
  return `${hh}:${mm}:${ss}.${ms}`
}

export function parseSlogLine(id: number, raw: string, source: LogSource): ParsedLogLine {
  if (source === 'agent' && raw.startsWith('{') && raw.endsWith('}')) {
    try {
      const obj = JSON.parse(raw) as Record<string, unknown>
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
        const rawTime = typeof obj.time === 'string' ? obj.time : ''
        const ts = rawTime ? formatIsoShort(rawTime) : ''
        const level = typeof obj.level === 'string' ? obj.level.toLowerCase() : 'info'
        const msg = typeof obj.msg === 'string' ? obj.msg : raw
        const extra: Array<[string, string]> = []
        for (const [k, v] of Object.entries(obj)) {
          if (k === 'time' || k === 'level' || k === 'msg') continue
          extra.push([k, typeof v === 'string' ? v : JSON.stringify(v)])
        }
        return { id, raw, ts, level, msg, extra, isJson: true }
      }
    } catch {
      // fall back to raw line
    }
  }
  return {
    id,
    raw,
    ts: '',
    level: source === 'access' ? 'access' : 'raw',
    msg: raw,
    extra: [],
    isJson: false,
  }
}
