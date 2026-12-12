import { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  Loader2,
  Pause,
  Play,
  RefreshCw,
  Search,
  Square,
  Trash2,
  Wifi,
  WifiOff,
} from 'lucide-react'
import { apiURL } from '@/api/http'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Tabs } from '@/components/ui/tabs'
import {
  DROPPED_RE,
  HIDDEN_DISCONNECT_MS,
  MAX_LINES,
  parseSlogLine,
  type ConnState,
  type LogSource,
  type ParsedLogLine,
} from './nodeLogsParser'
import { NodeLogsTerminal } from './NodeLogsTerminal'
import { pruneExpandedIds } from './nodeLogsUtils'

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

  // L05: 日志行淘汰或清空时同步淘汰已展开行 ID，避免不可见 ID 持续堆积
  useEffect(() => {
    setExpandedIds((prev) => pruneExpandedIds(prev, lines))
  }, [lines])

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
    setExpandedIds(new Set())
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

      <NodeLogsTerminal
        termRef={termRef}
        nodeOnline={nodeOnline}
        streaming={streaming}
        connState={connState}
        source={source}
        linesCount={lines.length}
        filteredLines={filteredLines}
        expandedIds={expandedIds}
        onStartStreaming={handleStartStreaming}
        onToggleExtra={toggleExtra}
        onScrollToBottom={scrollToBottom}
      />
    </Card>
  )
}
