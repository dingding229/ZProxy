import { useMemo, useState } from 'react'
import type { TopologyExtEntry, TopologyLink, TopologyServer } from '@/api/topology'
import {
  fmtBpsShort,
  fmtLatencyMs,
  fmtRelativeTime,
  formatLinkOrigin,
  formatLinkTarget,
  getReasonText,
  KIND_LABELS,
  NETWORK_LABELS,
  STATUS_PRIORITY,
} from '@/lib/topology/graph'
import { Badge } from '@/components/ui/badge'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { cn } from '@/lib/utils'
import { LinkStatusBadge } from './TopologyBadges'

type SortKey = 'status' | 'from' | 'to' | 'kind' | 'latency' | 'loss' | 'rate' | 'conns'

interface TopologyLinksTableProps {
  links: TopologyLink[]
  srvMap: Map<number, TopologyServer>
  extMap: Map<number, TopologyExtEntry>
  selectedLinkId: string | null
  onSelectLink: (link: TopologyLink) => void
  compactEmptyText?: string
}

export function TopologyLinksTable({
  links,
  srvMap,
  extMap,
  selectedLinkId,
  onSelectLink,
  compactEmptyText = '无匹配的链路',
}: TopologyLinksTableProps) {
  const [sortKey, setSortKey] = useState<SortKey>('status')
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc')

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))
    else {
      setSortKey(key)
      setSortDir('asc')
    }
  }

  const sorted = useMemo(() => {
    const dir = sortDir === 'asc' ? 1 : -1
    return [...links].sort((a, b) => {
      let d = 0
      if (sortKey === 'status') {
        d = STATUS_PRIORITY[a.status] - STATUS_PRIORITY[b.status]
      } else if (sortKey === 'from') {
        d = formatLinkOrigin(a, srvMap, extMap).localeCompare(formatLinkOrigin(b, srvMap, extMap), 'zh')
      } else if (sortKey === 'to') {
        d = formatLinkTarget(a, srvMap).localeCompare(formatLinkTarget(b, srvMap), 'zh')
      } else if (sortKey === 'kind') {
        d = a.kind.localeCompare(b.kind)
      } else if (sortKey === 'latency') {
        d = (a.latency_ms ?? 999999) - (b.latency_ms ?? 999999)
      } else if (sortKey === 'loss') {
        d = (a.loss_percent ?? -1) - (b.loss_percent ?? -1)
      } else if (sortKey === 'rate') {
        d = ((a.up_bps ?? 0) + (a.down_bps ?? 0)) - ((b.up_bps ?? 0) + (b.down_bps ?? 0))
      } else if (sortKey === 'conns') {
        d = (a.connections ?? -1) - (b.connections ?? -1)
      }
      return d * dir
    })
  }, [links, sortKey, sortDir, srvMap, extMap])

  const sortArrow = (k: SortKey) =>
    sortKey === k ? (sortDir === 'asc' ? ' ↑' : ' ↓') : ''

  return (
    <div className="w-full overflow-x-auto" data-allow-h-scroll="1">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="cursor-pointer select-none" onClick={() => toggleSort('status')}>
              状态{sortArrow('status')}
            </TableHead>
            <TableHead className="cursor-pointer select-none" onClick={() => toggleSort('from')}>
              起点服务器 / 入口{sortArrow('from')}
            </TableHead>
            <TableHead className="cursor-pointer select-none" onClick={() => toggleSort('to')}>
              目标服务器 / 地址:端口{sortArrow('to')}
            </TableHead>
            <TableHead className="cursor-pointer select-none" onClick={() => toggleSort('kind')}>
              类型{sortArrow('kind')}
            </TableHead>
            <TableHead>协议</TableHead>
            <TableHead className="cursor-pointer select-none" onClick={() => toggleSort('latency')}>
              延迟{sortArrow('latency')}
            </TableHead>
            <TableHead className="cursor-pointer select-none" onClick={() => toggleSort('loss')}>
              丢包{sortArrow('loss')}
            </TableHead>
            <TableHead>抖动</TableHead>
            <TableHead className="cursor-pointer select-none" onClick={() => toggleSort('rate')}>
              当前速率 ↑/↓{sortArrow('rate')}
            </TableHead>
            <TableHead className="cursor-pointer select-none" onClick={() => toggleSort('conns')}>
              连接数{sortArrow('conns')}
            </TableHead>
            <TableHead className="whitespace-nowrap">关联订阅节点</TableHead>
            <TableHead className="whitespace-nowrap">最后检测</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {sorted.length === 0 ? (
            <TableRow>
              <TableCell colSpan={12} className="py-6 text-center text-[13px] text-muted-foreground">
                {compactEmptyText}
              </TableCell>
            </TableRow>
          ) : (
            sorted.map((link) => {
              const reason = getReasonText(link)
              const isSel = selectedLinkId === link.id
              return (
                <TableRow
                  key={link.id}
                  data-testid={`link-row-${link.id}`}
                  onClick={() => onSelectLink(link)}
                  className={cn(
                    'cursor-pointer',
                    isSel && 'bg-primary-soft hover:bg-primary-soft',
                  )}
                >
                  <TableCell>
                    <LinkStatusBadge status={link.status} reason={link.reason} compact />
                    {reason && (
                      <div
                        className={cn(
                          'mt-0.5 text-[11.5px]',
                          link.status === 'down'
                            ? 'font-medium text-destructive'
                            : link.status === 'degraded'
                              ? 'font-medium text-warning'
                              : 'text-muted-foreground',
                        )}
                        title={link.reason ?? undefined}
                      >
                        {reason}
                      </div>
                    )}
                    {!reason && link.kind === 'ext_entry' && (
                      <div className="mt-0.5 text-[11.5px] text-muted-foreground">
                        外部服务器没有 Agent，无法检测
                      </div>
                    )}
                  </TableCell>
                  <TableCell>
                    <div className="font-medium text-foreground">
                      {formatLinkOrigin(link, srvMap, extMap)}
                    </div>
                    <div className="text-[11.5px] text-muted-foreground">{link.name}</div>
                  </TableCell>
                  <TableCell>
                    <div className="text-foreground">{formatLinkTarget(link, srvMap)}</div>
                    <div className="tabular-mono text-[11.5px] text-muted-foreground">
                      {link.to.host}
                      {link.to.port != null ? `:${link.to.port}` : ''}
                    </div>
                  </TableCell>
                  <TableCell className="whitespace-nowrap">
                    <Badge>{KIND_LABELS[link.kind]}</Badge>
                  </TableCell>
                  <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
                    {NETWORK_LABELS[link.network]}
                  </TableCell>
                  <TableCell
                    className={cn(
                      'tabular-mono whitespace-nowrap font-semibold',
                      link.status === 'down'
                        ? 'text-destructive'
                        : link.status === 'degraded'
                          ? 'text-warning'
                          : 'text-foreground',
                    )}
                  >
                    <div>{fmtLatencyMs(link.latency_ms, true)}</div>
                    {link.metric_source === 'manual' && (
                      <div className="whitespace-nowrap text-[11px] font-normal text-muted-foreground">
                        手动检测
                      </div>
                    )}
                  </TableCell>
                  <TableCell className="tabular-mono whitespace-nowrap">
                    {link.loss_percent != null ? `${link.loss_percent.toFixed(1)}%` : '—'}
                  </TableCell>
                  <TableCell className="tabular-mono whitespace-nowrap">
                    {fmtLatencyMs(link.jitter_ms, true)}
                  </TableCell>
                  <TableCell className="tabular-mono whitespace-nowrap">
                    {link.kind === 'ext_entry' ? (
                      <span className="text-[11.5px] text-muted-foreground">合并统计</span>
                    ) : link.up_bps == null && link.down_bps == null ? (
                      '—'
                    ) : (link.up_bps ?? 0) === 0 && (link.down_bps ?? 0) === 0 ? (
                      '0'
                    ) : (
                      `↑${fmtBpsShort(link.up_bps)} / ↓${fmtBpsShort(link.down_bps)}`
                    )}
                  </TableCell>
                  <TableCell className="tabular-mono whitespace-nowrap">
                    {link.connections != null ? link.connections.toLocaleString('en-US') : '—'}
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-[12px]">
                    {link.sub_node_ids.length > 0 ? `${link.sub_node_ids.length} 个` : '—'}
                  </TableCell>
                  <TableCell className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground">
                    {fmtRelativeTime(link.checked_at)}
                  </TableCell>
                </TableRow>
              )
            })
          )}
        </TableBody>
      </Table>
    </div>
  )
}

export function TopologyMobileList({
  links,
  srvMap,
  extMap,
  onSelectLink,
}: {
  links: TopologyLink[]
  srvMap: Map<number, TopologyServer>
  extMap: Map<number, TopologyExtEntry>
  onSelectLink: (link: TopologyLink) => void
}) {
  const sorted = useMemo(
    () => [...links].sort((a, b) => STATUS_PRIORITY[a.status] - STATUS_PRIORITY[b.status]),
    [links],
  )

  return (
    <div className="flex flex-col gap-2.5" data-testid="topology-mobile-list">
      <div className="flex items-center justify-between text-[13px] font-semibold text-foreground-secondary">
        <span>链路状态（{sorted.length}）</span>
      </div>
      {sorted.length === 0 ? (
        <div className="rounded-[10px] border border-border bg-card py-6 text-center text-[13px] text-muted-foreground">
          无匹配的链路
        </div>
      ) : (
        sorted.map((link) => {
          const reason = getReasonText(link)
          return (
            <button
              key={link.id}
              type="button"
              onClick={() => onSelectLink(link)}
              className={cn(
                'flex w-full flex-col gap-1.5 rounded-[10px] border bg-card px-3 py-2.5 text-left transition-colors hover:bg-accent cursor-pointer',
                link.status === 'down'
                  ? 'border-destructive-border'
                  : link.status === 'degraded'
                    ? 'border-warning-border'
                    : 'border-border',
              )}
            >
              <div className="flex items-center justify-between gap-2">
                <strong className="truncate text-[13px] font-semibold text-foreground">
                  {link.name}
                </strong>
                <LinkStatusBadge status={link.status} reason={link.reason} compact />
              </div>
              <div className="tabular-mono text-[12px] text-muted-foreground">
                {formatLinkOrigin(link, srvMap, extMap)} → {formatLinkTarget(link, srvMap)}
              </div>
              <div className="text-[12px] text-foreground-secondary">
                {reason ? (
                  <span
                    className={cn(
                      link.status === 'down'
                        ? 'font-medium text-destructive'
                        : link.status === 'degraded'
                          ? 'font-medium text-warning'
                          : 'text-muted-foreground',
                    )}
                  >
                    {reason}
                    {link.sub_node_ids.length > 0
                      ? ` · 关联 ${link.sub_node_ids.length} 个订阅节点`
                      : ''}
                  </span>
                ) : link.kind === 'ext_entry' ? (
                  <span className="text-muted-foreground">
                    外部服务器没有 Agent，无法检测
                  </span>
                ) : (
                  <span className="tabular-mono">
                    延迟 {fmtLatencyMs(link.latency_ms)}
                    {link.loss_percent != null ? ` · 丢包 ${link.loss_percent.toFixed(1)}%` : ''}
                    {link.connections != null ? ` · ${link.connections} 连接` : ''}
                  </span>
                )}
              </div>
            </button>
          )
        })
      )}
    </div>
  )
}
