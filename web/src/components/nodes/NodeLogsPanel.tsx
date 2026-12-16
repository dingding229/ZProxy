import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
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
import { nodeKeys } from '@/api/nodes'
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

const RECONNECT_BACKOFF_MS = [1_000, 2_000, 5_000, 10_000] as const
const MAX_AUTO_RECONNECT_ATTEMPTS = 6

interface ProbeFailureResult {
  offline: boolean
  fatal: boolean
  message: string
}

async function probeStreamFailure(
  url: string,
  signal: AbortSignal,
): Promise<ProbeFailureResult> {
  try {
    const resp = await fetch(url, { credentials: 'include', signal })
    if (resp.ok) {
      // Unexpectedly succeeded during probe — cancel body immediately so we don't leak a stream
      try {
        await resp.body?.cancel()
      } catch {
        // ignore
      }
      return { offline: false, fatal: false, message: '实时日志流连接中断，请点击重试' }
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
      return { offline: true, fatal: false, message: '服务器当前离线，无法建立实时日志流' }
    }
    if (resp.status === 429 || code === 'sse_limit_exceeded') {
      return { offline: false, fatal: true, message: '当前并发日志流已达上限，请先关闭其他日志页面后重试' }
    }
    if (resp.status === 404 || code === 'not_found') {
      return { offline: false, fatal: true, message: '服务器不存在或已被删除' }
    }
    if (resp.status === 501 || resp.status === 400) {
      return { offline: false, fatal: true, message: msg || '当前 Agent 不支持该日志流参数' }
    }
    if (resp.status === 401 || resp.status === 403) {
      return { offline: false, fatal: true, message: '登录会话已失效或无权限查看服务器日志，请重新登录' }
    }
    return { offline: false, fatal: false, message: msg || `日志流连接失败（HTTP ${resp.status}）` }
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      return { offline: false, fatal: false, message: '' }
    }
    return { offline: false, fatal: false, message: '无法连接主控日志流接口，请检查网络或稍后重试' }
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
  const queryClient = useQueryClient()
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
  const [reconnectAttempt, setReconnectAttempt] = useState(0)
  const [expandedIds, setExpandedIds] = useState<Set<number>>(() => new Set())
  const [copied, setCopied] = useState(false)

  const maxLines = Math.max(MAX_LINES, historyLines)
  const maxLinesRef = useRef(maxLines)
  maxLinesRef.current = maxLines

  const nodeOnlineRef = useRef(nodeOnline)
  nodeOnlineRef.current = nodeOnline

  const nextIdRef = useRef(1)
  const pausedRef = useRef(paused)
  const bufferRef = useRef<ParsedLogLine[]>([])
  const termRef = useRef<HTMLDivElement>(null)
  const esRef = useRef<EventSource | null>(null)
  const hiddenTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const handshakeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  // B09：错误探测与 EventSource 生命周期解耦，仅在切换节点/来源/手动操作/卸载时取消
  const probeAbortRef = useRef<AbortController | null>(null)
  const probeSeqRef = useRef(0)
  // B08：断线退避重连状态与用户主动停止标记
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const reconnectAttemptRef = useRef(0)
  const userStoppedRef = useRef(false)

  const cancelProbe = useCallback(() => {
    probeSeqRef.current += 1
    if (probeAbortRef.current) {
      probeAbortRef.current.abort()
      probeAbortRef.current = null
    }
  }, [])

  const clearReconnectTimer = useCallback(() => {
    if (reconnectTimerRef.current !== null) {
      clearTimeout(reconnectTimerRef.current)
      reconnectTimerRef.current = null
    }
  }, [])

  const closeCurrentStream = useCallback(() => {
    if (handshakeTimerRef.current !== null) {
      clearTimeout(handshakeTimerRef.current)
      handshakeTimerRef.current = null
    }
    if (esRef.current) {
      esRef.current.close()
      esRef.current = null
    }
  }, [])

  const refreshNodeStatus = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: nodeKeys.all })
    void queryClient.invalidateQueries({ queryKey: nodeKeys.detail(nodeId) })
  }, [queryClient, nodeId])

  const scheduleAutoReconnect = useCallback(
    (reasonHint?: string, fallbackOffline = false) => {
      if (userStoppedRef.current) {
        clearReconnectTimer()
        reconnectAttemptRef.current = 0
        setReconnectAttempt(0)
        setStreaming(false)
        setConnState(nodeOnlineRef.current ? 'idle' : 'offline')
        return
      }
      const nextAttempt = reconnectAttemptRef.current + 1
      if (nextAttempt > MAX_AUTO_RECONNECT_ATTEMPTS) {
        clearReconnectTimer()
        reconnectAttemptRef.current = 0
        setReconnectAttempt(0)
        setStreaming(false)
        if (fallbackOffline) {
          setErrorMessage(reasonHint || '服务器当前离线，多次重连仍未恢复，请稍后手动重试')
          setConnState('offline')
        } else {
          setErrorMessage(reasonHint || '服务器日志流多次自动重连失败，请检查服务器状态后点击「重新连接」')
          setConnState('error')
        }
        return
      }
      reconnectAttemptRef.current = nextAttempt
      setReconnectAttempt(nextAttempt)
      const delayMs = RECONNECT_BACKOFF_MS[(nextAttempt - 1) % RECONNECT_BACKOFF_MS.length]
      const delaySec = Math.round(delayMs / 1000)
      setErrorMessage(
        reasonHint
          ? `${reasonHint}（${delaySec} 秒后第 ${nextAttempt}/${MAX_AUTO_RECONNECT_ATTEMPTS} 次自动重连）`
          : `日志流连接已断开，${delaySec} 秒后第 ${nextAttempt}/${MAX_AUTO_RECONNECT_ATTEMPTS} 次自动重连…`,
      )
      setConnState('reconnecting')
      clearReconnectTimer()
      reconnectTimerRef.current = setTimeout(() => {
        reconnectTimerRef.current = null
        setReconnectTick((t) => t + 1)
      }, delayMs)
    },
    [clearReconnectTimer],
  )

  const runFailureProbe = useCallback(
    (url: string, allowAutoReconnect: boolean) => {
      cancelProbe()
      const seq = ++probeSeqRef.current
      const ctrl = new AbortController()
      probeAbortRef.current = ctrl
      void probeStreamFailure(url, ctrl.signal).then((res) => {
        if (probeSeqRef.current !== seq || ctrl.signal.aborted) return
        probeAbortRef.current = null
        if (res.offline) {
          refreshNodeStatus()
        }
        if (allowAutoReconnect && !res.fatal && !userStoppedRef.current) {
          scheduleAutoReconnect(res.message, res.offline)
          return
        }
        clearReconnectTimer()
        reconnectAttemptRef.current = 0
        setReconnectAttempt(0)
        setStreaming(false)
        if (res.offline) {
          setErrorMessage(res.message || '服务器当前离线，无法建立实时日志流')
          setConnState('offline')
        } else {
          setErrorMessage(res.message || '无法建立服务器日志流')
          setConnState('error')
        }
      })
    },
    [cancelProbe, clearReconnectTimer, refreshNodeStatus, scheduleAutoReconnect],
  )

  // 切换节点/来源/历史行数或组件卸载时，统一清理独立的错误探测与重连定时器
  useEffect(() => {
    return () => {
      cancelProbe()
      clearReconnectTimer()
    }
  }, [nodeId, source, historyLines, cancelProbe, clearReconnectTimer])

  // 切换节点时重置用户主动停止与退避计数
  useEffect(() => {
    userStoppedRef.current = false
    reconnectAttemptRef.current = 0
    setReconnectAttempt(0)
  }, [nodeId])

  // When autoStart is enabled and node transitions from offline -> online (and user did not manually stop), start streaming automatically
  useEffect(() => {
    if (!nodeOnline || userStoppedRef.current) return
    if (reconnectTimerRef.current !== null) {
      // 节点轮询已观察到重新上线，立即提前触发重连而不必等完剩余退避
      clearReconnectTimer()
      setReconnectTick((t) => t + 1)
      return
    }
    if (autoStart) {
      setStreaming(true)
    }
  }, [autoStart, nodeOnline, nodeId, clearReconnectTimer])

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
          userStoppedRef.current = true
          clearReconnectTimer()
          cancelProbe()
          reconnectAttemptRef.current = 0
          setReconnectAttempt(0)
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
  }, [streaming, closeCurrentStream, clearReconnectTimer, cancelProbe])

  // 非流式状态下同步外部 nodeOnline 变化（保留 error/paused_hidden 状态不被覆盖）
  useEffect(() => {
    if (streaming) return
    if (!nodeOnline) {
      setConnState((prev) => (prev === 'error' ? prev : 'offline'))
    } else {
      setConnState((prev) => (prev === 'offline' ? 'idle' : prev))
    }
  }, [nodeOnline, streaming])

  // Manage EventSource lifecycle strictly with full cleanup on node/source/lines/unmount
  useEffect(() => {
    closeCurrentStream()

    if (!streaming) {
      setConnState((prev) =>
        prev === 'paused_hidden' || prev === 'error' || prev === 'offline' ? prev : 'idle',
      )
      return
    }

    const isAutoRetry = reconnectAttemptRef.current > 0
    if (!nodeOnlineRef.current && !isAutoRetry) {
      setStreaming(false)
      setConnState('offline')
      return
    }

    let cancelled = false
    let everConnected = false
    let clearedForReconnect = false

    if (!isAutoRetry) {
      setLines([])
      bufferRef.current = []
      setBufferedCount(0)
      setDroppedCount(0)
      setExpandedIds(new Set())
      setErrorMessage('')
      setConnState('connecting')
    } else {
      setConnState('reconnecting')
    }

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
      if (isAutoRetry) {
        scheduleAutoReconnect('连接服务器日志流超时')
      } else {
        setStreaming(false)
        setErrorMessage('连接服务器日志流超时，请确认服务器在线且 Agent 版本支持实时日志回传')
        setConnState('error')
      }
    }, HANDSHAKE_TIMEOUT_MS)

    const markConnected = () => {
      everConnected = true
      clearHandshakeTimer()
      clearReconnectTimer()
      cancelProbe()
      if (isAutoRetry && !clearedForReconnect) {
        clearedForReconnect = true
        setLines([])
        bufferRef.current = []
        setBufferedCount(0)
        setDroppedCount(0)
        setExpandedIds(new Set())
      }
      if (reconnectAttemptRef.current !== 0) {
        reconnectAttemptRef.current = 0
        setReconnectAttempt(0)
      }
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
          refreshNodeStatus()
          if (everConnected || isAutoRetry) {
            scheduleAutoReconnect('服务器暂时离线', true)
          } else {
            setStreaming(false)
            setErrorMessage('服务器当前离线，无法建立实时日志流')
            setConnState('offline')
          }
        } else if (st.state === 'unsupported' || st.state === 'error') {
          closeCurrentStream()
          clearReconnectTimer()
          reconnectAttemptRef.current = 0
          setReconnectAttempt(0)
          setStreaming(false)
          setErrorMessage(st.message || '当前 Agent 不支持该日志流')
          setConnState('error')
        }
      } catch {
        // ignore
      }
    })

    // Named `event: close`（服务端在 Agent 断线时下发）：刷新节点状态并按退避策略主动重连（B08）
    es.addEventListener('close', () => {
      if (cancelled) return
      closeCurrentStream()
      refreshNodeStatus()
      scheduleAutoReconnect('服务器连接已断开', true)
    })

    es.onerror = () => {
      if (cancelled) return
      closeCurrentStream()
      // B08 + B09：已连接过或在重连周期内断开 → 走有上限退避自动重连；
      // 首次连接失败 → 立即执行与 EventSource 解耦的错误探测，把具体原因写回界面。
      const allowAutoReconnect = everConnected || isAutoRetry
      if (!allowAutoReconnect) {
        setStreaming(false)
        runFailureProbe(url, false)
        return
      }
      refreshNodeStatus()
      runFailureProbe(url, true)
    }

    return () => {
      cancelled = true
      clearHandshakeTimer()
      if (esRef.current === es) {
        esRef.current = null
      }
      es.close()
    }
  }, [
    nodeId,
    source,
    historyLines,
    streaming,
    reconnectTick,
    closeCurrentStream,
    clearReconnectTimer,
    cancelProbe,
    refreshNodeStatus,
    scheduleAutoReconnect,
    runFailureProbe,
  ])

  const handleSourceChange = (next: LogSource) => {
    if (next === source) return
    cancelProbe()
    clearReconnectTimer()
    reconnectAttemptRef.current = 0
    setReconnectAttempt(0)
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
    cancelProbe()
    clearReconnectTimer()
    reconnectAttemptRef.current = 0
    setReconnectAttempt(0)
    setHistoryLines(next)
  }

  const handleStartStreaming = () => {
    userStoppedRef.current = false
    cancelProbe()
    clearReconnectTimer()
    reconnectAttemptRef.current = 0
    setReconnectAttempt(0)
    setPaused(false)
    setErrorMessage('')
    setConnState('connecting')
    setStreaming(true)
    setReconnectTick((t) => t + 1)
  }

  const handleStopStreaming = () => {
    userStoppedRef.current = true
    cancelProbe()
    clearReconnectTimer()
    reconnectAttemptRef.current = 0
    setReconnectAttempt(0)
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
                断线重连中{reconnectAttempt > 0 ? `（${reconnectAttempt}/${MAX_AUTO_RECONNECT_ATTEMPTS}）` : '…'}
              </Badge>
            )}
            {connState === 'offline' && (
              <Badge variant="destructive">
                <WifiOff className="size-3" />
                服务器离线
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
              disabled={!nodeOnline && connState !== 'error' && connState !== 'offline'}
              onClick={handleStartStreaming}
            >
              <Play className="size-3.5" />
              {connState === 'paused_hidden'
                ? '继续查看'
                : connState === 'error' || connState === 'offline'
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
              onClick={() => {
                clearReconnectTimer()
                setReconnectTick((t) => t + 1)
              }}
            >
              <RefreshCw className="size-3.5" />
              立即重连
            </Button>
          )}
        </div>
      </div>

      {/* Auto-reconnecting banner (B08) */}
      {connState === 'reconnecting' && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-warning-border bg-warning-soft px-4 py-2 text-[12px] text-warning">
          <span className="flex items-center gap-1.5">
            <Loader2 className="size-3.5 shrink-0 animate-spin" />
            {errorMessage || '服务器日志流已断开，正在尝试自动重连…'}
          </span>
          <div className="flex items-center gap-1.5">
            <Button
              variant="outline"
              size="xs"
              onClick={() => {
                clearReconnectTimer()
                setReconnectTick((t) => t + 1)
              }}
            >
              <RefreshCw className="size-3" />
              立即重连
            </Button>
          </div>
        </div>
      )}

      {/* Error banner when lines already exist, or offline detected by failure probe */}
      {((connState === 'error' && lines.length > 0) ||
        (connState === 'offline' && Boolean(errorMessage))) && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-destructive/30 bg-destructive/10 px-4 py-2 text-[12px] text-destructive">
          <span className="flex items-center gap-1.5">
            <AlertTriangle className="size-3.5 shrink-0" />
            {errorMessage || '服务器日志流已断开'}
          </span>
          <Button variant="destructive-outline" size="xs" onClick={handleStartStreaming}>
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
        nodeOnline={nodeOnline && connState !== 'offline'}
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
