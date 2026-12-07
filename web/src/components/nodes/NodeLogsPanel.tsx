import { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  ArrowDownToLine,
  ChevronDown,
  ChevronRight,
  Loader2,
  Pause,
  Play,
  RefreshCw,
  ScrollText,
  Search,
  Square,
  Terminal,
  Trash2,
  Wifi,
  WifiOff,
} from 'lucide-react'
import { apiURL } from '@/api/http'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Tabs } from '@/components/ui/tabs'

type LogSource = 'agent' | 'access'
type ConnState = 'idle' | 'connecting' | 'connected' | 'reconnecting' | 'offline' | 'paused_hidden'

interface ParsedLogLine {
  id: number
  raw: string
  ts: string
  level: string
  msg: string
  extra: Array<[string, string]>
  isJson: boolean
}

const MAX_LINES = 1500
const HIDDEN_DISCONNECT_MS = 30_000
const DROPPED_RE = /\[dropped\s+(\d+)\s+lines?\]/i

function parseSlogLine(id: number, raw: string, source: LogSource): ParsedLogLine {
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

function formatIsoShort(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso.slice(0, 19)
  const hh = String(d.getHours()).padStart(2, '0')
  const mm = String(d.getMinutes()).padStart(2, '0')
  const ss = String(d.getSeconds()).padStart(2, '0')
  const ms = String(d.getMilliseconds()).padStart(3, '0')
  return `${hh}:${mm}:${ss}.${ms}`
}

export function NodeLogsPanel({
  nodeId,
  nodeOnline,
}: {
  nodeId: number
  nodeOnline: boolean
}) {
  const [source, setSource] = useState<LogSource>('agent')
  const [streaming, setStreaming] = useState(false)
  const [paused, setPaused] = useState(false)
  const [autoScroll, setAutoScroll] = useState(true)
  const [keyword, setKeyword] = useState('')
  const [levelFilter, setLevelFilter] = useState('all')
  const [lines, setLines] = useState<ParsedLogLine[]>([])
  const [droppedCount, setDroppedCount] = useState(0)
  const [bufferedCount, setBufferedCount] = useState(0)
  const [connState, setConnState] = useState<ConnState>(nodeOnline ? 'idle' : 'offline')
  const [reconnectTick, setReconnectTick] = useState(0)
  const [expandedIds, setExpandedIds] = useState<Set<number>>(() => new Set())

  const nextIdRef = useRef(1)
  const pausedRef = useRef(paused)
  const bufferRef = useRef<ParsedLogLine[]>([])
  const termRef = useRef<HTMLDivElement>(null)
  const esRef = useRef<EventSource | null>(null)
  const hiddenTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  const closeCurrentStream = () => {
    if (esRef.current) {
      esRef.current.close()
      esRef.current = null
    }
  }

  useEffect(() => {
    pausedRef.current = paused
    if (!paused && bufferRef.current.length > 0) {
      const flushed = bufferRef.current
      bufferRef.current = []
      setBufferedCount(0)
      setLines((prev) => [...prev, ...flushed].slice(-MAX_LINES))
    }
  }, [paused])

  // Auto-disconnect SSE when page stays hidden for > 30s
  useEffect(() => {
    const clearHiddenTimer = () => {
      if (hiddenTimerRef.current !== null) {
        clearTimeout(hiddenTimerRef.current)
        hiddenTimerRef.current = null
      }
    }

    if (!streaming) {
      clearHiddenTimer()
      return
    }

    const onVisibilityChange = () => {
      if (document.visibilityState === 'hidden') {
        clearHiddenTimer()
        hiddenTimerRef.current = setTimeout(() => {
          closeCurrentStream()
          setStreaming(false)
          setConnState('paused_hidden')
        }, HIDDEN_DISCONNECT_MS)
      } else {
        clearHiddenTimer()
      }
    }

    document.addEventListener('visibilitychange', onVisibilityChange)
    return () => {
      document.removeEventListener('visibilitychange', onVisibilityChange)
      clearHiddenTimer()
    }
  }, [streaming])

  // Manage EventSource lifecycle strictly on demand (never auto-connect on mount)
  useEffect(() => {
    closeCurrentStream()

    if (!nodeOnline) {
      setStreaming(false)
      setConnState('offline')
      return
    }

    if (!streaming) {
      setConnState((prev) => (prev === 'paused_hidden' ? 'paused_hidden' : 'idle'))
      return
    }

    setLines([])
    bufferRef.current = []
    setBufferedCount(0)
    setDroppedCount(0)
    setExpandedIds(new Set())
    setConnState('connecting')

    const url = apiURL(`api/nodes/${nodeId}/logs?source=${source}&lines=200`)
    const es = new EventSource(url, { withCredentials: true })
    esRef.current = es

    const ingestPayload = (rawData: string) => {
      try {
        const parsed = JSON.parse(rawData) as { source?: string; lines?: string[] }
        const incoming = Array.isArray(parsed.lines) ? parsed.lines : []
        if (incoming.length === 0) return

        const batch: ParsedLogLine[] = []
        let droppedDelta = 0
        for (const text of incoming) {
          const dm = text.match(DROPPED_RE)
          if (dm) {
            droppedDelta += Number(dm[1]) || 0
          }
          batch.push(parseSlogLine(nextIdRef.current++, text, source))
        }
        if (droppedDelta > 0) {
          setDroppedCount((c) => c + droppedDelta)
        }

        if (pausedRef.current) {
          bufferRef.current = [...bufferRef.current, ...batch].slice(-MAX_LINES)
          setBufferedCount(bufferRef.current.length)
        } else {
          setLines((prev) => [...prev, ...batch].slice(-MAX_LINES))
        }
      } catch {
        const item = parseSlogLine(nextIdRef.current++, rawData, source)
        if (pausedRef.current) {
          bufferRef.current = [...bufferRef.current, item].slice(-MAX_LINES)
          setBufferedCount(bufferRef.current.length)
        } else {
          setLines((prev) => [...prev, item].slice(-MAX_LINES))
        }
      }
    }

    es.onopen = () => {
      setConnState('connected')
    }

    // Default unnamed SSE message (logs.go `data: {...}`)
    es.onmessage = (ev) => {
      setConnState('connected')
      if (typeof ev.data === 'string' && ev.data) ingestPayload(ev.data)
    }

    // Named `event: log`
    es.addEventListener('log', (ev) => {
      setConnState('connected')
      const data = (ev as MessageEvent).data
      if (typeof data === 'string' && data) ingestPayload(data)
    })

    // Named `event: status`
    es.addEventListener('status', (ev) => {
      const data = (ev as MessageEvent).data
      if (typeof data !== 'string') return
      try {
        const st = JSON.parse(data) as { state?: string }
        if (st.state === 'connected') setConnState('connected')
        else if (st.state === 'node_offline') {
          closeCurrentStream()
          setStreaming(false)
          setConnState('offline')
        }
      } catch {
        // ignore
      }
    })

    // Named `event: close`
    es.addEventListener('close', () => {
      closeCurrentStream()
      setStreaming(false)
      setConnState('offline')
    })

    es.onerror = () => {
      setConnState((prev) => (prev === 'offline' ? 'offline' : 'reconnecting'))
    }

    return () => {
      if (esRef.current === es) {
        esRef.current = null
      }
      es.close()
    }
  }, [nodeId, nodeOnline, source, streaming, reconnectTick])

  const handleSourceChange = (next: LogSource) => {
    if (next === source) return
    // Always close old EventSource immediately before switching source
    closeCurrentStream()
    setLines([])
    bufferRef.current = []
    setBufferedCount(0)
    setDroppedCount(0)
    setExpandedIds(new Set())
    setSource(next)
  }

  const handleStartStreaming = () => {
    if (!nodeOnline) return
    setPaused(false)
    setConnState('connecting')
    setStreaming(true)
  }

  const handleStopStreaming = () => {
    closeCurrentStream()
    setStreaming(false)
    setPaused(false)
    setConnState(nodeOnline ? 'idle' : 'offline')
  }

  const filteredLines = useMemo(() => {
    const kw = keyword.trim().toLowerCase()
    return lines.filter((l) => {
      if (source === 'agent' && levelFilter !== 'all' && l.level !== levelFilter) {
        return false
      }
      if (kw && !l.raw.toLowerCase().includes(kw)) {
        return false
      }
      return true
    })
  }, [lines, source, levelFilter, keyword])

  useEffect(() => {
    if (!autoScroll || paused) return
    const el = termRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [filteredLines, autoScroll, paused])

  const toggleExtra = (id: number) => {
    setExpandedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const clearLines = () => {
    setLines([])
    bufferRef.current = []
    setBufferedCount(0)
    setDroppedCount(0)
  }

  const scrollToBottom = () => {
    const el = termRef.current
    if (el) el.scrollTop = el.scrollHeight
  }

  return (
    <Card className="overflow-hidden">
      <CardHeader className="pb-3">
        <div>
          <CardTitle className="flex flex-wrap items-center gap-2">
            <Terminal className="size-4" />
            <span>实时日志（SSE）</span>
            {connState === 'idle' && <Badge variant="default">未连接</Badge>}
            {connState === 'paused_hidden' && (
              <Badge variant="warning">
                <Pause className="size-3" />
                后台已自动暂停
              </Badge>
            )}
            {connState === 'connected' && !paused && (
              <Badge variant="success">
                <Wifi className="size-3" />
                实时连接中
              </Badge>
            )}
            {connState === 'connected' && paused && (
              <Badge variant="warning">
                <Pause className="size-3" />
                已暂停{bufferedCount > 0 ? ` (+${bufferedCount})` : ''}
              </Badge>
            )}
            {connState === 'connecting' && (
              <Badge variant="info">
                <Loader2 className="size-3 animate-spin" />
                连接中…
              </Badge>
            )}
            {connState === 'reconnecting' && (
              <Badge variant="destructive">
                <Loader2 className="size-3 animate-spin" />
                断线重连中…
              </Badge>
            )}
            {connState === 'offline' && (
              <Badge variant="destructive">
                <WifiOff className="size-3" />
                节点离线
              </Badge>
            )}
          </CardTitle>
          <CardDescription>
            按需建立 SSE 日志流（页面切至后台超过 30 秒自动断开）；Agent 日志自动解析 slog JSON 字段
          </CardDescription>
        </div>
        <Tabs
          value={source}
          onChange={handleSourceChange}
          className="border-b-0"
          items={[
            { value: 'agent', label: 'Agent 日志' },
            { value: 'access', label: '访问日志' },
          ]}
        />
      </CardHeader>

      {/* Controls Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 border-y border-border bg-muted/40 px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          {!streaming ? (
            <Button
              variant="default"
              size="xs"
              disabled={!nodeOnline}
              onClick={handleStartStreaming}
            >
              <Play className="size-3.5" />
              {connState === 'paused_hidden' ? '继续查看' : '开始查看实时日志'}
            </Button>
          ) : (
            <>
              <Button
                variant={paused ? 'default' : 'outline'}
                size="xs"
                onClick={() => setPaused((p) => !p)}
              >
                {paused ? <Play className="size-3.5" /> : <Pause className="size-3.5" />}
                {paused ? `继续${bufferedCount > 0 ? ` (${bufferedCount})` : ''}` : '暂停'}
              </Button>
              <Button variant="outline" size="xs" onClick={handleStopStreaming}>
                <Square className="size-3" />
                断开
              </Button>
            </>
          )}

          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-subtle" />
            <Input
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              placeholder="关键字过滤…"
              className="h-7 w-[180px] pl-8 text-[12px] sm:w-[210px]"
            />
          </div>

          {source === 'agent' && (
            <Select
              value={levelFilter}
              onChange={setLevelFilter}
              className="w-[116px]"
              ariaLabel="日志级别筛选"
              options={[
                { value: 'all', label: '全部级别' },
                { value: 'debug', label: 'DEBUG' },
                { value: 'info', label: 'INFO' },
                { value: 'warn', label: 'WARN' },
                { value: 'error', label: 'ERROR' },
              ]}
            />
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <label className="inline-flex items-center gap-1.5 text-[12px] text-muted-foreground cursor-pointer">
            <input
              type="checkbox"
              checked={autoScroll}
              onChange={(e) => setAutoScroll(e.target.checked)}
              className="size-3.5 accent-primary"
            />
            <span>自动滚到底部</span>
          </label>
          <Button variant="outline" size="xs" onClick={clearLines}>
            <Trash2 className="size-3.5" />
            清屏
          </Button>
          {connState === 'reconnecting' && streaming && (
            <Button
              variant="destructive-outline"
              size="xs"
              onClick={() => setReconnectTick((t) => t + 1)}
            >
              <RefreshCw className="size-3.5" />
              重连
            </Button>
          )}
        </div>
      </div>

      {/* Hidden-tab auto-paused banner */}
      {connState === 'paused_hidden' && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-warning-border bg-warning-soft px-4 py-2 text-[12px] text-warning">
          <span className="flex items-center gap-1.5">
            <Pause className="size-3.5 shrink-0" />
            已暂停，点击继续（页面不可见超过 30 秒已自动断开实时日志连接以节省资源）
          </span>
          <Button variant="default" size="xs" disabled={!nodeOnline} onClick={handleStartStreaming}>
            <Play className="size-3" />
            点击继续
          </Button>
        </div>
      )}

      {/* Dropped lines banner */}
      {droppedCount > 0 && (
        <div className="flex items-center justify-between gap-2 border-b border-warning-border bg-warning-soft px-4 py-2 text-[12px] text-warning">
          <span className="flex items-center gap-1.5">
            <AlertTriangle className="size-3.5 shrink-0" />
            已丢弃 <strong>{droppedCount}</strong> 行（超过 500 行/秒限流上限）
          </span>
          <Button variant="outline" size="xs" onClick={() => setDroppedCount(0)}>
            知道了
          </Button>
        </div>
      )}

      {/* Terminal Output */}
      <div
        ref={termRef}
        className="tabular-mono h-[360px] overflow-y-auto bg-[#0c1218] py-2 text-[12px] leading-[1.6] text-[#e2e8f0]"
      >
        {!nodeOnline ? (
          <div className="flex h-full flex-col items-center justify-center gap-2 px-6 text-center text-[#94a3b8]">
            <WifiOff className="size-6 opacity-70" />
            <div className="font-sans text-[13px] font-medium text-[#cbd5e1]">
              节点当前离线，无法建立实时日志流
            </div>
            <div className="font-sans text-[12px]">
              Agent 重新连入上线后，可点击「开始查看实时日志」。
            </div>
          </div>
        ) : !streaming && lines.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-3 px-6 text-center text-[#94a3b8]">
            <Terminal className="size-7 opacity-75" />
            <div className="font-sans text-[13px] font-medium text-[#cbd5e1]">
              {connState === 'paused_hidden'
                ? '已暂停，点击继续查看实时日志'
                : '默认不自动建立日志连接，以节省主控与节点资源'}
            </div>
            <Button variant="default" size="sm" onClick={handleStartStreaming}>
              <Play className="size-3.5" />
              {connState === 'paused_hidden' ? '点击继续' : '开始查看实时日志'}
            </Button>
          </div>
        ) : filteredLines.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-2 px-6 text-center text-[#94a3b8]">
            <ScrollText className="size-6 opacity-70" />
            <div className="font-sans text-[13px] font-medium text-[#cbd5e1]">
              {lines.length === 0
                ? source === 'access'
                  ? '暂无访问日志（请确认入站已开启访问日志开关）'
                  : '等待日志输出…'
                : '当前过滤条件下没有匹配的日志行'}
            </div>
          </div>
        ) : (
          filteredLines.map((l) => {
            const expanded = expandedIds.has(l.id)
            const lvlCls =
              l.level === 'error'
                ? 'bg-red-500/20 text-red-400'
                : l.level === 'warn'
                  ? 'bg-amber-500/20 text-amber-300'
                  : l.level === 'debug'
                    ? 'bg-slate-500/20 text-slate-400'
                    : l.level === 'access'
                      ? 'bg-teal-500/20 text-teal-300'
                      : 'bg-sky-500/20 text-sky-300'
            return (
              <div
                key={l.id}
                className={cn(
                  'border-l-2 border-transparent px-3 py-0.5 hover:bg-white/[0.04]',
                  l.level === 'warn' && 'border-l-amber-400 bg-amber-500/[0.05]',
                  l.level === 'error' && 'border-l-red-500 bg-red-500/[0.08]',
                )}
              >
                <div className="flex items-baseline gap-2">
                  {l.ts ? <span className="shrink-0 text-[11px] text-[#64748b]">{l.ts}</span> : null}
                  {l.level !== 'raw' ? (
                    <span
                      className={cn(
                        'shrink-0 rounded px-1.5 text-[10px] font-semibold uppercase',
                        lvlCls,
                      )}
                    >
                      {l.level}
                    </span>
                  ) : null}
                  <span className="min-w-0 flex-1 break-all">{l.msg}</span>
                  {l.extra.length > 0 && (
                    <button
                      type="button"
                      onClick={() => toggleExtra(l.id)}
                      className="inline-flex shrink-0 items-center gap-0.5 rounded bg-white/10 px-1.5 py-0 text-[10.5px] text-[#94a3b8] hover:bg-white/15 hover:text-white cursor-pointer"
                    >
                      {expanded ? (
                        <ChevronDown className="size-3" />
                      ) : (
                        <ChevronRight className="size-3" />
                      )}
                      {l.extra.length} 字段
                    </button>
                  )}
                </div>
                {expanded && l.extra.length > 0 && (
                  <div className="mt-1 ml-4 flex flex-wrap gap-x-3 gap-y-0.5 border-l border-white/15 pl-2.5 text-[11px] text-[#94a3b8]">
                    {l.extra.map(([k, v]) => (
                      <span key={k} className="break-all">
                        <span className="text-[#5eead4]">{k}</span>={v}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )
          })
        )}
      </div>

      {/* Footer */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border bg-muted/40 px-4 py-2 text-[12px] text-muted-foreground">
        <span className="tabular-mono">
          显示 {filteredLines.length} / {lines.length} 行
        </span>
        <Button variant="outline" size="xs" onClick={scrollToBottom}>
          <ArrowDownToLine className="size-3.5" />
          回到底部
        </Button>
      </div>
    </Card>
  )
}
