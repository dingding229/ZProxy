import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link } from '@tanstack/react-router'
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  ExternalLink,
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
import { toast } from 'sonner'
import { apiURL } from '@/api/http'
import { copyText } from '@/lib/clipboard'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { buttonVariants } from '@/components/ui/button-variants'
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Tabs } from '@/components/ui/tabs'
import {
  DEFAULT_HISTORY_LINES,
  DROPPED_RE,
  HANDSHAKE_TIMEOUT_MS,
  HIDDEN_DISCONNECT_MS,
  HISTORY_LINE_OPTIONS,
  MAX_LINES,
  parseSlogLine,
  type ConnState,
  type LogSource,
  type ParsedLogLine,
} from './nodeLogsParser'
import { NodeLogsTerminal } from './NodeLogsTerminal'
import { pruneExpandedIds } from './nodeLogsUtils'

const MAX_RECONNECT_ERRORS = 3

async function probeStreamFailure(
  url: string,
  signal: AbortSignal,
): Promise<{ offline: boolean; message: string }> {
  try {
    const resp = await fetch(url, { credentials: 'include', signal })
    if (resp.ok) {
      // Unexpectedly succeeded during probe — cancel body immediately so we don't leak a stream
      try {
        await resp.body?.cancel()
      } catch {
        // ignore
      }
      return { offline: false, message: '实时日志流连接中断，请点击重试' }
    }
    let code = ''
    let msg = ''
    try {
      const data = (await resp.json()) as { error?: { code?: string; message?: string }; code?: string; message?: string }
      code = data.error?.code ?? data.code ?? ''
      msg = data.error?.message ?? data.message ?? ''
    } catch {
      // ignore non-JSON body
    }
    if (resp.status === 409 || code === 'node_offline') {
      return { offline: true, message: '节点当前离线，无法建立实时日志流' }
    }
    if (resp.status === 429 || code === 'sse_limit_exceeded') {
      return { offline: false, message: '当前并发日志流已达上限，请先关闭其他日志页面后重试' }
    }
    if (resp.status === 404 || code === 'not_found') {
      return { offline: false, message: '节点不存在或已被删除' }
    }
    if (resp.status === 501 || resp.status === 400) {
      return { offline: false, message: msg || '当前 Agent 不支持该日志流参数' }
    }
    if (resp.status === 401 || resp.status === 403) {
      return { offline: false, message: '登录会话已失效或无权限查看节点日志，请重新登录' }
    }
    return { offline: false, message: msg || `日志流连接失败（HTTP ${resp.status}）` }
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      return { offline: false, message: '' }
    }
    return { offline: false, message: '无法连接主控日志流接口，请检查网络或稍后重试' }
  }
}

export interface NodeLogsPanelProps {
  nodeId: number
  nodeName?: string
  nodeOnline: boolean
  /** Controlled log source; when omitted, manages internal state defaulting to 'agent'. */
  source?: LogSource
  onSourceChange?: (next: LogSource) => void
  /** Auto-start SSE stream when online (used in Log Center; Node Detail defaults to false). */
  autoStart?: boolean
  /** Show "在日志中心打开" deep-link button (used in Node Detail). */
  showOpenInLogCenter?: boolean
  /** Custom height class for the terminal scroll container. */
  heightClassName?: string
}

export function NodeLogsPanel({
  nodeId,
  nodeName,
  nodeOnline,
  source: controlledSource,
  onSourceChange,
  autoStart = false,
  showOpenInLogCenter = false,
  heightClassName = 'h-[360px]',
}: NodeLogsPanelProps) {
  const [internalSource, setInternalSource] = useState<LogSource>('agent')
  const source: LogSource = controlledSource ?? internalSource

  const [historyLines, setHistoryLines] = useState<number>(DEFAULT_HISTORY_LINES)
  const [streaming, setStreaming] = useState<boolean>(autoStart && nodeOnline)
  const [paused, setPaused] = useState(false)
  const [autoScroll, setAutoScroll] = useState(true)
  const [keyword, setKeyword] = useState('')
  const [levelFilter, setLevelFilter] = useState('all')
  const [lines, setLines] = useState<ParsedLogLine[]>([])
  const [droppedCount, setDroppedCount] = useState(0)
  const [bufferedCount, setBufferedCount] = useState(0)
  const [connState, setConnState] = useState<ConnState>(
    !nodeOnline ? 'offline' : autoStart ? 'connecting' : 'idle',
  )
  const [errorMessage, setErrorMessage] = useState('')
  const [reconnectTick, setReconnectTick] = useState(0)
  const [expandedIds, setExpandedIds] = useState<Set<number>>(() => new Set())
  const [copied, setCopied] = useState(false)

  const maxLines = Math.max(MAX_LINES, historyLines)
  const maxLinesRef = useRef(maxLines)
  maxLinesRef.current = maxLines

  const nextIdRef = useRef(1)
  const pausedRef = useRef(paused)
  const bufferRef = useRef<ParsedLogLine[]>([])
  const termRef = useRef<HTMLDivElement>(null)
  const esRef = useRef<EventSource | null>(null)
  const hiddenTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const handshakeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const probeAbortRef = useRef<AbortController | null>(null)

  const closeCurrentStream = useCallback(() => {
    if (handshakeTimerRef.current !== null) {
      clearTimeout(handshakeTimerRef.current)
      handshakeTimerRef.current = null
    }
    if (probeAbortRef.current) {
      probeAbortRef.current.abort()
      probeAbortRef.current = null
    }
    if (esRef.current) {
      esRef.current.close()
      esRef.current = null
    }
  }, [])

  // When autoStart is enabled and node transitions from offline -> online, start streaming automatically
  useEffect(() => {
    if (autoStart && nodeOnline) {
      setStreaming(true)
    }
  }, [autoStart, nodeOnline, nodeId])

  useEffect(() => {
    pausedRef.current = paused
    if (!paused && bufferRef.current.length > 0) {
      const flushed = bufferRef.current
      bufferRef.current = []
      setBufferedCount(0)
      setLines((prev) => [...prev, ...flushed].slice(-maxLinesRef.current))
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
  }, [streaming, closeCurrentStream])

  // Manage EventSource lifecycle strictly with full cleanup on node/source/lines/unmount
  useEffect(() => {
    closeCurrentStream()

    if (!nodeOnline) {
      setStreaming(false)
      setErrorMessage('')
      setConnState('offline')
      return
    }

    if (!streaming) {
      setConnState((prev) =>
        prev === 'paused_hidden' || prev === 'error' ? prev : 'idle',
      )
      return
    }

    let cancelled = false
    let everConnected = false
    let reconnectErrors = 0

    setLines([])
    bufferRef.current = []
    setBufferedCount(0)
    setDroppedCount(0)
    setExpandedIds(new Set())
    setErrorMessage('')
    setConnState('connecting')

    const url = apiURL(`api/nodes/${nodeId}/logs?source=${source}&lines=${historyLines}`)
    const es = new EventSource(url, { withCredentials: true })
    esRef.current = es

    const clearHandshakeTimer = () => {
      if (handshakeTimerRef.current !== null) {
        clearTimeout(handshakeTimerRef.current)
        handshakeTimerRef.current = null
      }
    }

    handshakeTimerRef.current = setTimeout(() => {
      if (cancelled || everConnected) return
      closeCurrentStream()
      setStreaming(false)
      setErrorMessage('连接节点日志流超时，请确认节点在线且 Agent 版本支持实时日志回传')
      setConnState('error')
    }, HANDSHAKE_TIMEOUT_MS)

    const markConnected = () => {
      everConnected = true
      reconnectErrors = 0
      clearHandshakeTimer()
      setErrorMessage('')
      setConnState('connected')
    }

    const ingestPayload = (rawData: string) => {
      const cap = maxLinesRef.current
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
          bufferRef.current = [...bufferRef.current, ...batch].slice(-cap)
          setBufferedCount(bufferRef.current.length)
        } else {
          setLines((prev) => [...prev, ...batch].slice(-cap))
        }
      } catch {
        const item = parseSlogLine(nextIdRef.current++, rawData, source)
        if (pausedRef.current) {
          bufferRef.current = [...bufferRef.current, item].slice(-cap)
          setBufferedCount(bufferRef.current.length)
        } else {
          setLines((prev) => [...prev, item].slice(-cap))
        }
      }
    }

    es.onopen = () => {
      if (cancelled) return
      markConnected()
    }

    // Default unnamed SSE message (logs.go `data: {...}`)
    es.onmessage = (ev) => {
      if (cancelled) return
      markConnected()
      if (typeof ev.data === 'string' && ev.data) ingestPayload(ev.data)
    }

    // Named `event: log`
    es.addEventListener('log', (ev) => {
      if (cancelled) return
      markConnected()
      const data = (ev as MessageEvent).data
      if (typeof data === 'string' && data) ingestPayload(data)
    })

    // Named `event: status`
    es.addEventListener('status', (ev) => {
      if (cancelled) return
      const data = (ev as MessageEvent).data
      if (typeof data !== 'string') return
      try {
        const st = JSON.parse(data) as { state?: string; message?: string }
        if (st.state === 'connected') markConnected()
        else if (st.state === 'node_offline') {
          closeCurrentStream()
          setStreaming(false)
          setConnState('offline')
        } else if (st.state === 'unsupported' || st.state === 'error') {
          closeCurrentStream()
          setStreaming(false)
          setErrorMessage(st.message || '当前 Agent 不支持该日志流')
          setConnState('error')
        }
      } catch {
        // ignore
      }
    })

    // Named `event: close`
    es.addEventListener('close', () => {
      if (cancelled) return
      closeCurrentStream()
      setStreaming(false)
      setConnState('offline')
    })

    es.onerror = () => {
      if (cancelled) return
      // Initial handshake failed (e.g. 409 node_offline, 429 limit, 501 unsupported) — stop spinning
      if (!everConnected || es.readyState === EventSource.CLOSED) {
        closeCurrentStream()
        setStreaming(false)
        const ctrl = new AbortController()
        probeAbortRef.current = ctrl
        void probeStreamFailure(url, ctrl.signal).then((res) => {
          if (cancelled || ctrl.signal.aborted) return
          if (res.offline) {
            setErrorMessage('')
            setConnState('offline')
          } else {
            setErrorMessage(res.message || '无法建立节点日志流')
            setConnState('error')
          }
        })
        return
      }

      reconnectErrors += 1
      if (reconnectErrors >= MAX_RECONNECT_ERRORS) {
        closeCurrentStream()
        setStreaming(false)
        setErrorMessage('节点日志流多次重连失败，请检查节点连接状态后手动重试')
        setConnState('error')
        return
      }
      setConnState('reconnecting')
    }

    return () => {
      cancelled = true
      clearHandshakeTimer()
      if (probeAbortRef.current) {
        probeAbortRef.current.abort()
        probeAbortRef.current = null
      }
      if (esRef.current === es) {
        esRef.current = null
      }
      es.close()
    }
  }, [nodeId, nodeOnline, source, historyLines, streaming, reconnectTick, closeCurrentStream])

  const handleSourceChange = (next: LogSource) => {
    if (next === source) return
    closeCurrentStream()
    setLines([])
    bufferRef.current = []
    setBufferedCount(0)
    setDroppedCount(0)
    setExpandedIds(new Set())
    setErrorMessage('')
    if (onSourceChange) {
      onSourceChange(next)
    } else {
      setInternalSource(next)
    }
  }

  const handleHistoryLinesChange = (raw: string) => {
    const next = Number(raw)
    if (!Number.isFinite(next) || next <= 0 || next === historyLines) return
    setHistoryLines(next)
  }

  const handleStartStreaming = () => {
    if (!nodeOnline) return
    setPaused(false)
    setErrorMessage('')
    setConnState('connecting')
    setStreaming(true)
    setReconnectTick((t) => t + 1)
  }

  const handleStopStreaming = () => {
    closeCurrentStream()
    setStreaming(false)
    setPaused(false)
    setErrorMessage('')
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

  const handleCopyLogs = async () => {
    if (filteredLines.length === 0) return
    const text = filteredLines.map((l) => l.raw).join('\n')
    const ok = await copyText(text)
    if (ok) {
      setCopied(true)
      toast.success(`已复制 ${filteredLines.length} 行日志`)
      window.setTimeout(() => setCopied(false), 1800)
    } else {
      toast.error('复制失败，请手动选中复制')
    }
  }

  const handleDownloadLogs = () => {
    if (filteredLines.length === 0) return
    const text = filteredLines.map((l) => l.raw).join('\n') + '\n'
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' })
    const href = URL.createObjectURL(blob)
    const safeName = (nodeName || `node-${nodeId}`).replace(/[^a-zA-Z0-9._-]+/g, '-')
    const a = document.createElement('a')
    a.href = href
    a.download = `${safeName}-${source}.log`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(href)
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
            {connState === 'error' && (
              <Badge variant="destructive">
                <AlertTriangle className="size-3" />
                连接失败
              </Badge>
            )}
          </CardTitle>
          <CardDescription>
            按需建立 SSE 日志流（页面切至后台超过 30 秒自动断开）；Agent 日志自动解析 slog JSON 字段
          </CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Tabs
            value={source}
            onChange={handleSourceChange}
            className="border-b-0"
            items={[
              { value: 'agent', label: 'Agent 日志' },
              { value: 'access', label: '访问日志' },
            ]}
          />
          {showOpenInLogCenter && (
            <Link
              to="/logs"
              search={{ tab: 'agent', node: String(nodeId), source } as never}
              className={buttonVariants({ variant: 'outline', size: 'xs' })}
            >
              <ExternalLink className="size-3.5" />
              在日志中心打开
            </Link>
          )}
        </div>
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
              {connState === 'paused_hidden'
                ? '继续查看'
                : connState === 'error'
                  ? '重新连接'
                  : '开始查看实时日志'}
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
              className="h-7 w-[170px] pl-8 text-[12px] sm:w-[200px]"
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
                { value: 'error', label: 'ERROR' },
                { value: 'warn', label: 'WARN' },
                { value: 'info', label: 'INFO' },
                { value: 'debug', label: 'DEBUG' },
              ]}
            />
          )}

          <Select
            value={String(historyLines)}
            onChange={handleHistoryLinesChange}
            className="w-[108px]"
            ariaLabel="历史行数"
            options={HISTORY_LINE_OPTIONS.map((n) => ({
              value: String(n),
              label: `${n} 行`,
            }))}
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="inline-flex cursor-pointer items-center gap-1.5 text-[12px] text-muted-foreground">
            <input
              type="checkbox"
              checked={autoScroll}
              onChange={(e) => setAutoScroll(e.target.checked)}
              className="size-3.5 accent-primary"
            />
            <span>自动滚到底部</span>
          </label>
          <Button
            variant="outline"
            size="xs"
            disabled={filteredLines.length === 0}
            onClick={() => void handleCopyLogs()}
          >
            {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
            复制
          </Button>
          <Button
            variant="outline"
            size="xs"
            disabled={filteredLines.length === 0}
            onClick={handleDownloadLogs}
          >
            <Download className="size-3.5" />
            下载
          </Button>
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

      {/* Error banner when lines already exist */}
      {connState === 'error' && lines.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-destructive/30 bg-destructive/10 px-4 py-2 text-[12px] text-destructive">
          <span className="flex items-center gap-1.5">
            <AlertTriangle className="size-3.5 shrink-0" />
            {errorMessage || '节点日志流已断开'}
          </span>
          <Button variant="destructive-outline" size="xs" disabled={!nodeOnline} onClick={handleStartStreaming}>
            <RefreshCw className="size-3" />
            重新连接
          </Button>
        </div>
      )}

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

      {/* Dropped lines warning banner */}
      {droppedCount > 0 && (
        <div className="flex items-center gap-2 border-b border-warning-border bg-warning-soft px-4 py-2 text-[12px] text-warning">
          <AlertTriangle className="size-3.5 shrink-0" />
          <span>
            日志速率过高，已丢弃 <strong>{droppedCount}</strong> 行（缓冲区上限 {maxLines} 行）
          </span>
        </div>
      )}

      <NodeLogsTerminal
        termRef={termRef}
        nodeOnline={nodeOnline}
        streaming={streaming}
        connState={connState}
        errorMessage={errorMessage}
        source={source}
        linesCount={lines.length}
        filteredLines={filteredLines}
        expandedIds={expandedIds}
        heightClassName={heightClassName}
        onStartStreaming={handleStartStreaming}
        onRetry={handleStartStreaming}
        onToggleExtra={toggleExtra}
        onScrollToBottom={scrollToBottom}
      />
    </Card>
  )
}
