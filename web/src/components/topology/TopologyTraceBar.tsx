import { Fragment } from 'react'
import type {
  TopologyExtEntry,
  TopologyLink,
  TopologyPath,
  TopologyServer,
} from '@/api/topology'
import { fmtLatencyMs, formatLinkOrigin, getReasonText } from '@/lib/topology/graph'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

interface TopologyTraceBarProps {
  path: TopologyPath
  linkMap: Map<string, TopologyLink>
  srvMap: Map<number, TopologyServer>
  extMap: Map<number, TopologyExtEntry>
  onClear: () => void
}

export function TopologyTraceBar({
  path,
  linkMap,
  srvMap,
  extMap,
  onClear,
}: TopologyTraceBarProps) {
  const linkHops = path.hops.filter((h) => h.link_id != null && linkMap.has(h.link_id))

  let totalLat = 0
  let measuredCount = 0
  let hasUnmeasured = false
  let failed = false

  const segments: Array<{
    key: string
    firstNode: { label: string; isExt: boolean; offline: boolean; sub?: string } | null
    connector: { text: string; tone: 'ok' | 'warn' | 'err' | 'muted' }
    targetNode: { label: string; unreached: boolean; isLast: boolean }
  }> = []

  linkHops.forEach((hop, idx) => {
    const link = linkMap.get(hop.link_id!)!
    let firstNode: { label: string; isExt: boolean; offline: boolean; sub?: string } | null = null

    if (idx === 0) {
      if (link.kind === 'ext_entry' && link.from.ext_entry_id != null) {
        const ext = extMap.get(link.from.ext_entry_id)
        firstNode = {
          label: ext ? ext.name : `外部入口 #${link.from.ext_entry_id}`,
          isExt: true,
          offline: false,
          sub: ext ? `${ext.host}:${ext.port}` : undefined,
        }
      } else {
        const originSrv = link.from.server_id != null ? srvMap.get(link.from.server_id) : undefined
        const originOff = originSrv ? !originSrv.online : false
        firstNode = {
          label: formatLinkOrigin(link, srvMap, extMap),
          isExt: false,
          offline: originOff,
        }
        if (originOff) failed = true
      }
    }

    let connector: { text: string; tone: 'ok' | 'warn' | 'err' | 'muted' }
    if (failed) {
      connector = { text: '— 未到达 →', tone: 'muted' }
    } else if (link.kind === 'ext_entry') {
      hasUnmeasured = true
      connector = { text: '— 未检测 →', tone: 'muted' }
    } else if (link.status === 'down') {
      failed = true
      connector = { text: `— ✕ ${getReasonText(link) || '故障'} →`, tone: 'err' }
    } else if (link.status === 'degraded') {
      if (link.latency_ms != null) {
        totalLat += link.latency_ms
        measuredCount += 1
      } else {
        hasUnmeasured = true
      }
      const loss = link.loss_percent ? ` · ${link.loss_percent.toFixed(1)}%丢包` : ''
      connector = {
        text: `— ${link.latency_ms != null ? fmtLatencyMs(link.latency_ms) : '延迟高'}${loss} →`,
        tone: 'warn',
      }
    } else if (link.status === 'unknown' || link.status === 'disabled') {
      hasUnmeasured = true
      connector = { text: `— ${link.status === 'disabled' ? '已停用' : '未检测'} →`, tone: 'muted' }
    } else {
      if (link.latency_ms != null) {
        totalLat += link.latency_ms
        measuredCount += 1
      } else {
        hasUnmeasured = true
      }
      connector = {
        text: `— ${link.latency_ms != null ? fmtLatencyMs(link.latency_ms) : '正常'} →`,
        tone: 'ok',
      }
    }

    const isLast = idx === linkHops.length - 1
    const nextLink = !isLast ? linkMap.get(linkHops[idx + 1].link_id!) : undefined
    const toSrv = link.to.server_id != null ? srvMap.get(link.to.server_id) : undefined
    const targetBase = toSrv ? toSrv.name : link.to.host
    let targetLabel: string
    if (isLast) {
      targetLabel = `出口 ${targetBase}${toSrv?.address ? ` (${toSrv.address})` : ''}`
    } else if (nextLink && nextLink.kind === 'chain_outbound') {
      targetLabel = `${targetBase} · ${nextLink.from.outbound_name || '链式出站'}`
    } else {
      const p = nextLink?.from.port ?? link.to.port
      targetLabel = p != null ? `${targetBase}:${p}` : targetBase
    }

    segments.push({
      key: `${hop.link_id}-${idx}`,
      firstNode,
      connector,
      targetNode: { label: targetLabel, unreached: failed, isLast },
    })
  })

  return (
    <div
      className="flex flex-col gap-2 border-b border-border bg-muted px-3.5 py-2.5"
      data-testid="topology-trace-bar"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 text-[12.5px]">
        <strong className="font-semibold text-foreground">路径追踪：{path.name}</strong>
        <div className="flex items-center gap-2.5">
          <span className="tabular-mono text-muted-foreground">
            {failed ? (
              <strong className="font-semibold text-destructive">链路中断</strong>
            ) : measuredCount === 0 ? (
              <>
                累计延迟 <strong className="font-semibold text-foreground">—</strong>
              </>
            ) : (
              <>
                累计延迟{' '}
                <strong className="font-semibold text-foreground">
                  {fmtLatencyMs(totalLat, true)}
                </strong>
                {hasUnmeasured && (
                  <span className="ml-1 font-sans text-[11.5px] text-muted-foreground">
                    （不含未检测段）
                  </span>
                )}
              </>
            )}
          </span>
          <Button variant="outline" size="xs" onClick={onClear}>
            清除追踪
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <span className="inline-flex items-center gap-1.5 rounded-[6px] border border-border bg-card px-2 py-1 text-[12px] font-semibold text-foreground">
          客户端
        </span>
        {segments.map((seg) => (
          <Fragment key={seg.key}>
            {seg.firstNode && (
              <>
                <span className="text-muted-subtle" aria-hidden="true">
                  →
                </span>
                <span
                  className={cn(
                    'inline-flex items-center gap-1.5 rounded-[6px] border px-2 py-1 text-[12px]',
                    seg.firstNode.isExt
                      ? 'border-dashed border-border-strong bg-muted/60 text-foreground'
                      : seg.firstNode.offline
                        ? 'border-destructive-border bg-destructive-soft text-destructive'
                        : 'border-border bg-card text-foreground',
                  )}
                >
                  {seg.firstNode.isExt ? (
                    <Badge className="px-1.5 py-0 text-[10.5px]">外部</Badge>
                  ) : (
                    <StatusDot variant={seg.firstNode.offline ? 'destructive' : 'success'} />
                  )}
                  <strong className="font-semibold">{seg.firstNode.label}</strong>
                  {seg.firstNode.sub && (
                    <span className="tabular-mono text-[11.5px] text-muted-foreground">
                      {seg.firstNode.sub}
                    </span>
                  )}
                  {seg.firstNode.offline && <span>离线</span>}
                </span>
              </>
            )}

            <span
              className={cn(
                'tabular-mono inline-flex items-center whitespace-nowrap rounded-full border px-2 py-0.5 text-[11.5px]',
                seg.connector.tone === 'err' &&
                  'border-destructive-border bg-destructive-soft font-semibold text-destructive',
                seg.connector.tone === 'warn' &&
                  'border-warning-border bg-warning-soft font-semibold text-warning',
                seg.connector.tone === 'ok' &&
                  'border-success-border bg-success-soft text-success',
                seg.connector.tone === 'muted' && 'border-border bg-card text-muted-foreground',
              )}
            >
              {seg.connector.text}
            </span>

            <span
              className={cn(
                'inline-flex items-center gap-1.5 rounded-[6px] border px-2 py-1 text-[12px]',
                seg.targetNode.unreached
                  ? 'border-dashed border-border bg-card text-muted-foreground opacity-65'
                  : 'border-border bg-card text-foreground',
              )}
            >
              {!seg.targetNode.unreached && <StatusDot variant="success" />}
              <strong className="font-semibold">{seg.targetNode.label}</strong>
              {seg.targetNode.unreached ? (
                <span>未到达</span>
              ) : (
                seg.targetNode.isLast && (
                  <Badge variant="success" className="px-1.5 py-0 text-[10.5px]">
                    正常
                  </Badge>
                )
              )}
            </span>
          </Fragment>
        ))}
      </div>
    </div>
  )
}
