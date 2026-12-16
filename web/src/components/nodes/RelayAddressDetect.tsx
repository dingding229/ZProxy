import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Loader2,
  Radar,
  X,
  XCircle,
} from 'lucide-react'
import {
  nodesApi,
  useNodes,
  type NodeItem,
  type RelayAddressDetectResponse,
  type RelayDetectCandidate,
  type RelayDetectSourceResult,
} from '@/api/nodes'
import { ApiError } from '@/api/http'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'

const CAP_RELAY_PATH_PROBE = 'probe.relay_path.v1'

function formatSourceError(err?: string): string {
  switch (err) {
    case 'timeout':
      return '超时'
    case 'refused':
      return '拒绝连接'
    case 'unreachable':
      return '不可达'
    case 'mismatch':
      return '身份不符'
    default:
      return err || '不可用'
  }
}

function formatSourceResult(r: RelayDetectSourceResult): { text: string; tone: string } {
  switch (r.status) {
    case 'verified':
      return { text: `可用 ${r.latency_ms ?? 0} ms`, tone: 'text-success' }
    case 'reachable':
      return { text: `可连通（未确认身份）${r.latency_ms ?? 0} ms`, tone: 'text-warning' }
    case 'mismatch':
      return { text: '身份不符（非本服务器）', tone: 'text-destructive' }
    case 'unsupported':
      return { text: r.error || '需升级到 Agent 1.0.4', tone: 'text-muted-foreground' }
    case 'offline':
      return { text: '服务器离线', tone: 'text-muted-foreground' }
    default:
      return { text: `不可用（${formatSourceError(r.error)}）`, tone: 'text-destructive' }
  }
}

function formatCandidateStatus(c: RelayDetectCandidate): { text: string; tone: string } {
  switch (c.status) {
    case 'verified':
      if (c.verified_via_business_port) {
        return { text: `可用（通过业务端口确认） ${c.max_latency_ms ?? 0} ms`, tone: 'text-success' }
      }
      return { text: `可用 ${c.max_latency_ms ?? 0} ms`, tone: 'text-success' }
    case 'partial': {
      const failed = c.unreachable_nodes?.length
        ? `（${c.unreachable_nodes.join('、')} 不通）`
        : ''
      return { text: `部分服务器不通${failed}`, tone: 'text-warning' }
    }
    case 'reachable':
      return { text: `可连通但未确认是本机（${c.max_latency_ms ?? 0} ms）`, tone: 'text-warning' }
    case 'mismatch':
      return { text: '不可用（身份不符）', tone: 'text-destructive' }
    default:
      return { text: '不可用', tone: 'text-destructive' }
  }
}

function formatCandidateTag(c: RelayDetectCandidate): string {
  const scopeText = c.scope === 'private' ? '私网' : '公网'
  if (c.source_kind === 'extra') return `手填 · ${scopeText}`
  if (c.label) {
    if (c.label.includes('公网') && c.scope === 'public') return c.label
    return `${c.label} · ${scopeText}`
  }
  return scopeText
}

export function RelayAddressDetect({
  node,
  currentValue,
  onSelect,
  children,
}: {
  node: NodeItem
  currentValue: string
  onSelect: (address: string) => void
  children: ReactNode
}) {
  const nodesQ = useNodes()
  const [detecting, setDetecting] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [result, setResult] = useState<RelayAddressDetectResponse | null>(null)
  const [expanded, setExpanded] = useState<Record<string, boolean>>({})
  const abortRef = useRef<AbortController | null>(null)

  useEffect(() => {
    setResult(null)
    setErrorMsg(null)
    setExpanded({})
    return () => {
      abortRef.current?.abort()
    }
  }, [node.id])

  const otherNodes = useMemo(
    () => (nodesQ.data ?? []).filter((n) => n.id !== node.id),
    [nodesQ.data, node.id],
  )
  const hasOtherNodes = otherNodes.length > 0
  const hasCapability = (node.capabilities ?? []).includes(CAP_RELAY_PATH_PROBE)
  const trimmedInput = currentValue.trim()

  const disableReason = useMemo(() => {
    if (!node.online) return '当前服务器离线，无法自动识别'
    if (!hasCapability) return '当前服务器需升级到 Agent 1.0.4 才能使用自动识别'
    if (!trimmedInput && !hasOtherNodes) return '暂无其他服务器可用于发起连通性测试'
    if (!hasOtherNodes) return '暂无其他服务器可用于发起连通性测试'
    return ''
  }, [node.online, hasCapability, trimmedInput, hasOtherNodes])

  const handleDetect = async () => {
    if (detecting) return
    abortRef.current?.abort()
    const ctrl = new AbortController()
    abortRef.current = ctrl
    setDetecting(true)
    setErrorMsg(null)
    try {
      const extra = trimmedInput ? [trimmedInput] : undefined
      const resp = await nodesApi.detectRelayAddress(
        node.id,
        extra ? { extra_addresses: extra } : {},
        ctrl.signal,
      )
      setResult(resp)
      setExpanded({})
    } catch (err) {
      if (ctrl.signal.aborted) return
      setErrorMsg(err instanceof ApiError ? err.message : '自动识别失败，请稍后重试')
    } finally {
      if (abortRef.current === ctrl) {
        abortRef.current = null
        setDetecting(false)
      }
    }
  }

  const handleCancel = () => {
    abortRef.current?.abort()
    abortRef.current = null
    setDetecting(false)
  }

  const toggleExpand = (addr: string) => {
    setExpanded((prev) => ({ ...prev, [addr]: !prev[addr] }))
  }

  return (
    <div className="flex flex-col gap-2 min-w-0">
      <div className="flex items-center gap-2 min-w-0">
        {children}
        {detecting ? (
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleCancel}
            className="shrink-0"
            data-testid="relay-detect-cancel"
          >
            <X className="size-3.5" />
            取消
          </Button>
        ) : (
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleDetect}
            disabled={Boolean(disableReason)}
            title={disableReason || '从转发服务器实测本服务器的候选地址连通性与延迟'}
            className="shrink-0"
            data-testid="relay-detect-btn"
          >
            <Radar className="size-3.5" />
            自动识别
          </Button>
        )}
      </div>

      {disableReason && (
        <p className="m-0 text-[11.5px] text-muted-foreground" data-testid="relay-detect-disabled-hint">
          {disableReason}
        </p>
      )}

      {!disableReason && !detecting && !result && !errorMsg && (
        <p className="m-0 text-[11.5px] text-muted-foreground">
          服务商专线或 NAT 映射地址若不在本机网卡上，可先在上方输入框手填后再点「自动识别」。
        </p>
      )}

      {detecting && (
        <div
          className="flex items-center gap-2 rounded-[8px] border border-border bg-muted/40 px-3 py-2.5 text-[12px] text-muted-foreground"
          data-testid="relay-detect-loading"
        >
          <Loader2 className="size-3.5 shrink-0 animate-spin text-primary" />
          <span>正在从转发服务器实测各候选地址连通性与延迟…</span>
        </div>
      )}

      {errorMsg && (
        <div
          className="flex items-start gap-2 rounded-[8px] border border-destructive/30 bg-destructive-soft px-3 py-2 text-[12px] text-destructive"
          data-testid="relay-detect-error"
        >
          <XCircle className="mt-0.5 size-3.5 shrink-0" />
          <span className="break-words">{errorMsg}</span>
        </div>
      )}

      {result && (
        <div
          className="flex flex-col gap-2 rounded-[8px] border border-border bg-muted/30 p-3 min-w-0"
          data-testid="relay-detect-results"
        >
          {result.recommended?.leave_empty && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-[6px] border border-primary/25 bg-primary-soft px-2.5 py-2 text-[12px] text-primary-ink">
              <div className="flex items-center gap-1.5 min-w-0">
                <CheckCircle2 className="size-3.5 shrink-0" />
                <span className="break-words">当前公网地址已是最佳，留空即可</span>
              </div>
              {trimmedInput && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-6 px-2 text-[11px] shrink-0"
                  onClick={() => onSelect('')}
                >
                  清空输入框
                </Button>
              )}
            </div>
          )}

          {result.sources.some((s) => s.status === 'unsupported') && (
            <div className="flex items-start gap-1.5 text-[11.5px] text-muted-foreground">
              <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warning" />
              <span className="break-words">
                部分来源服务器需升级到 Agent 1.0.4，未参与本次实测：
                {result.sources
                  .filter((s) => s.status === 'unsupported')
                  .map((s) => s.node_name)
                  .join('、')}
              </span>
            </div>
          )}

          <div className="flex flex-col divide-y divide-border/70">
            {result.candidates.map((c) => {
              const st = formatCandidateStatus(c)
              const isExpanded = Boolean(expanded[c.address])
              const canUse = c.status === 'verified' || c.status === 'partial' || c.status === 'reachable'
              const isCurrent = trimmedInput.toLowerCase() === c.address.toLowerCase()

              return (
                <div
                  key={c.address}
                  className="flex flex-col gap-1.5 py-2 first:pt-0 last:pb-0 min-w-0"
                  data-testid="relay-detect-row"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2 min-w-0">
                    <div className="flex flex-col gap-0.5 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                        <button
                          type="button"
                          onClick={() => toggleExpand(c.address)}
                          className="inline-flex items-center gap-1 text-left cursor-pointer min-w-0 max-w-full"
                          title="展开各转发服务器实测结果"
                        >
                          {isExpanded ? (
                            <ChevronDown className="size-3.5 shrink-0 text-muted-foreground" />
                          ) : (
                            <ChevronRight className="size-3.5 shrink-0 text-muted-foreground" />
                          )}
                          <span className="tabular-mono break-all text-[12.5px] font-medium text-foreground">
                            {c.address}
                          </span>
                        </button>
                        <Badge variant="default" className="text-[10.5px] px-1.5 py-0">
                          {formatCandidateTag(c)}
                        </Badge>
                        {c.recommended && (
                          <Badge variant="success" className="text-[10.5px] px-1.5 py-0">
                            推荐
                          </Badge>
                        )}
                      </div>
                      <div className={`pl-4 text-[11.5px] break-words ${st.tone}`}>
                        {st.text}
                      </div>
                      {c.scope === 'private' && (
                        <div className="pl-4 text-[11px] text-muted-foreground">
                          仅与本服务器在同一内网或专线的服务器能使用
                        </div>
                      )}
                      {c.status === 'reachable' && (
                        <div className="pl-4 flex items-start gap-1 text-[11px] text-warning">
                          <AlertTriangle className="mt-0.5 size-3 shrink-0" />
                          <span>未确认目标为本服务器（仅 TCP 端口可通），使用前请核实</span>
                        </div>
                      )}
                    </div>

                    {canUse && (
                      <Button
                        type="button"
                        variant={c.recommended && !result.recommended?.leave_empty ? 'default' : 'outline'}
                        size="sm"
                        className="h-7 px-2.5 text-[11.5px] shrink-0"
                        onClick={() => onSelect(c.address)}
                        disabled={isCurrent}
                        data-testid="relay-detect-use-btn"
                      >
                        {isCurrent ? '已填入' : '使用'}
                      </Button>
                    )}
                  </div>

                  {isExpanded && (
                    <div className="ml-4 flex flex-col gap-1 rounded-[6px] bg-background/70 px-2.5 py-1.5 text-[11.5px]">
                      {c.results.map((r) => {
                        const fmt = formatSourceResult(r)
                        return (
                          <div
                            key={`${c.address}-${r.node_id}`}
                            className="flex flex-wrap items-center justify-between gap-2 min-w-0"
                          >
                            <span className="text-foreground break-all">{r.node_name}</span>
                            <span className={`tabular-mono ${fmt.tone}`}>{fmt.text}</span>
                          </div>
                        )
                      })}
                    </div>
                  )}
                </div>
              )
            })}
          </div>

          <p className="m-0 border-t border-border/70 pt-2 text-[11px] text-muted-foreground">
            点击「使用」仅填入上方输入框，不会自动保存；服务商专线/NAT 地址若未列出，可先手填再重新识别。
          </p>
        </div>
      )}
    </div>
  )
}
