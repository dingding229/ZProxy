import { memo, type RefObject } from 'react'
import {
  AlertTriangle,
  ArrowDownToLine,
  ChevronDown,
  ChevronRight,
  Loader2,
  Play,
  RefreshCw,
  ScrollText,
  Terminal,
  WifiOff,
} from 'lucide-react'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import type { ConnState, LogSource, ParsedLogLine } from './nodeLogsParser'

const LogLineRow = memo(function LogLineRow({
  line: l,
  expanded,
  onToggleExtra,
}: {
  line: ParsedLogLine
  expanded: boolean
  onToggleExtra: (id: number) => void
}) {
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
            className={cn('shrink-0 rounded px-1.5 text-[10px] font-semibold uppercase', lvlCls)}
          >
            {l.level}
          </span>
        ) : null}
        <span className="min-w-0 flex-1 break-all">{l.msg}</span>
        {l.extra.length > 0 && (
          <button
            type="button"
            onClick={() => onToggleExtra(l.id)}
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

export function NodeLogsTerminal({
  termRef,
  nodeOnline,
  streaming,
  connState,
  errorMessage,
  source,
  linesCount,
  filteredLines,
  expandedIds,
  heightClassName = 'h-[360px]',
  onStartStreaming,
  onRetry,
  onToggleExtra,
  onScrollToBottom,
}: {
  termRef: RefObject<HTMLDivElement | null>
  nodeOnline: boolean
  streaming: boolean
  connState: ConnState
  errorMessage?: string
  source: LogSource
  linesCount: number
  filteredLines: ParsedLogLine[]
  expandedIds: Set<number>
  heightClassName?: string
  onStartStreaming: () => void
  onRetry?: () => void
  onToggleExtra: (id: number) => void
  onScrollToBottom: () => void
}) {
  return (
    <>
      <div
        ref={termRef}
        className={cn(
          'tabular-mono overflow-y-auto bg-[#0c1218] py-2 text-[12px] leading-[1.6] text-[#e2e8f0]',
          heightClassName,
        )}
      >
        {!nodeOnline ? (
          <div className="flex h-full flex-col items-center justify-center gap-2 px-6 text-center text-[#94a3b8]">
            <WifiOff className="size-6 opacity-70" />
            <div className="font-sans text-[13px] font-medium text-[#cbd5e1]">
              服务器当前离线，无法建立实时日志流
            </div>
            <div className="font-sans text-[12px]">
              Agent 重新连入上线后，可点击「开始查看实时日志」。
            </div>
          </div>
        ) : connState === 'error' && linesCount === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-3 px-6 text-center text-[#94a3b8]">
            <AlertTriangle className="size-6 text-amber-400" />
            <div className="font-sans text-[13px] font-medium text-[#cbd5e1]">
              {errorMessage || '无法建立服务器日志流'}
            </div>
            <div className="font-sans text-[12px]">
              请确认服务器在线、并发日志流未超限且 Agent 版本支持实时日志回传。
            </div>
            {onRetry && (
              <Button variant="outline" size="sm" onClick={onRetry}>
                <RefreshCw className="size-3.5" />
                重新连接
              </Button>
            )}
          </div>
        ) : !streaming && linesCount === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-3 px-6 text-center text-[#94a3b8]">
            <Terminal className="size-7 opacity-75" />
            <div className="font-sans text-[13px] font-medium text-[#cbd5e1]">
              {connState === 'paused_hidden'
                ? '已暂停，点击继续查看实时日志'
                : '默认不自动建立日志连接，以节省主控与服务器资源'}
            </div>
            <Button variant="default" size="sm" onClick={onStartStreaming}>
              <Play className="size-3.5" />
              {connState === 'paused_hidden' ? '点击继续' : '开始查看实时日志'}
            </Button>
          </div>
        ) : connState === 'connecting' && linesCount === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-2 px-6 text-center text-[#94a3b8]">
            <Loader2 className="size-5 animate-spin opacity-80" />
            <div className="font-sans text-[13px] font-medium text-[#cbd5e1]">
              正在连接服务器日志流…
            </div>
          </div>
        ) : filteredLines.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-2 px-6 text-center text-[#94a3b8]">
            <ScrollText className="size-6 opacity-70" />
            <div className="font-sans text-[13px] font-medium text-[#cbd5e1]">
              {linesCount === 0
                ? source === 'access'
                  ? '暂无访问日志（请确认入站已开启访问日志开关）'
                  : '等待日志输出…'
                : '当前过滤条件下没有匹配的日志行'}
            </div>
          </div>
        ) : (
          filteredLines.map((l) => (
            <LogLineRow
              key={l.id}
              line={l}
              expanded={expandedIds.has(l.id)}
              onToggleExtra={onToggleExtra}
            />
          ))
        )}
      </div>

      {/* Footer */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border bg-muted/40 px-4 py-2 text-[12px] text-muted-foreground">
        <span className="tabular-mono">
          显示 {filteredLines.length} / {linesCount} 行
        </span>
        <Button variant="outline" size="xs" onClick={onScrollToBottom}>
          <ArrowDownToLine className="size-3.5" />
          回到底部
        </Button>
      </div>
    </>
  )
}
