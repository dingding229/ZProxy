import { infrastructureLabel } from '@/lib/connDisplay'
import { Fragment } from 'react'
import { ChevronDown, ChevronRight, Copy, Globe, Info, ShieldBan } from 'lucide-react'
import { useUserAccess } from '@/api/users'
import type { UserAccessDomainItem, UserAccessEntry } from '@/api/types'
import { fmtBytes, fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { CardContent } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { formatSniffProtocol as formatAccessProtocol } from '@/lib/sniffProtocols'
import {
  copyAccessField,
  fmtAccessTime,
  fmtDurationMs,
  normalizeAccessIP,
  parseSourceAddress,
  SNELL_EMPTY_SOURCE_HINT,
} from './userAccessLogUtils'

export function AccessEntriesTable({
  rows,
  nodeNameMap,
  relayIPByTargetNode,
  inboundNameMap,
  inboundProtoMap,
  onBlockSourceIP,
}: {
  rows: UserAccessEntry[]
  nodeNameMap: Map<number, string>
  relayIPByTargetNode?: Map<number, Map<string, string>>
  inboundNameMap: Map<string, string>
  inboundProtoMap: Map<string, string>
  onBlockSourceIP?: (ip: string) => void
}) {
  return (
    <div className="overflow-x-auto">
      <Table className="min-w-[700px]">
        <TableHeader>
          <TableRow>
            <TableHead className="w-[8%] whitespace-nowrap">时间</TableHead>
            <TableHead className="w-[16%]">服务器 / 入站</TableHead>
            <TableHead className="w-[21%]">来源</TableHead>
            <TableHead className="w-[31%]">目标</TableHead>
            <TableHead className="w-[6%] whitespace-nowrap">协议</TableHead>
            <TableHead className="w-[11%] whitespace-nowrap text-right">流量</TableHead>
            <TableHead className="w-[7%] whitespace-nowrap text-right">时长</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((e, idx) => (
            <AccessEntryRow
              key={`${e.time}-${e.node_id}-${e.destination}-${idx}`}
              entry={e}
              nodeNameMap={nodeNameMap}
              relayIPByTargetNode={relayIPByTargetNode}
              inboundNameMap={inboundNameMap}
              inboundProtoMap={inboundProtoMap}
              onBlockSourceIP={onBlockSourceIP}
            />
          ))}
        </TableBody>
      </Table>
    </div>
  )
}

function DomainDetailSubpanel({
  userId,
  domain,
  from,
  to,
  nodeId,
  nodeNameMap,
  relayIPByTargetNode,
  inboundNameMap,
  inboundProtoMap,
  onBlockSourceIP,
}: {
  userId: number
  domain: string
  from: number
  to: number
  nodeId?: number
  nodeNameMap: Map<number, string>
  relayIPByTargetNode?: Map<number, Map<string, string>>
  inboundNameMap: Map<string, string>
  inboundProtoMap: Map<string, string>
  onBlockSourceIP?: (ip: string) => void
}) {
  const subQ = useUserAccess(
    userId,
    {
      from,
      to,
      node_id: nodeId,
      keyword: domain,
      group_by: 'none',
      limit: 50,
    },
    { enabled: true },
  )

  if (subQ.isLoading) {
    return (
      <div className="flex flex-col gap-2 py-2">
        <Skeleton className="h-8 w-full" />
        <Skeleton className="h-8 w-full" />
      </div>
    )
  }
  if (subQ.isError) {
    return (
      <div className="py-2 text-[12px] text-destructive">
        加载「{domain}」明细失败：{subQ.error instanceof Error ? subQ.error.message : '请稍后重试'}
      </div>
    )
  }
  const rows = subQ.data?.entries ?? []
  if (rows.length === 0) {
    return <div className="py-2 text-[12px] text-muted-foreground">该时间段内暂无明细连接</div>
  }

  return (
    <div className="flex flex-col gap-1.5">
      <div className="text-[11px] font-medium text-muted-foreground">
        「{domain}」最近 {rows.length} 条连接明细
      </div>
      <div className="overflow-hidden rounded-[8px] border border-border bg-card">
        <AccessEntriesTable
          rows={rows}
          nodeNameMap={nodeNameMap}
          relayIPByTargetNode={relayIPByTargetNode}
          inboundNameMap={inboundNameMap}
          inboundProtoMap={inboundProtoMap}
          onBlockSourceIP={onBlockSourceIP}
        />
      </div>
    </div>
  )
}

function AccessEntryRow({
  entry: e,
  nodeNameMap,
  relayIPByTargetNode,
  inboundNameMap,
  inboundProtoMap,
  onBlockSourceIP,
}: {
  entry: UserAccessEntry
  nodeNameMap: Map<number, string>
  relayIPByTargetNode?: Map<number, Map<string, string>>
  inboundNameMap: Map<string, string>
  inboundProtoMap: Map<string, string>
  onBlockSourceIP?: (ip: string) => void
}) {
  const nodeLabel = e.node_name || nodeNameMap.get(e.node_id) || (e.node_id ? `服务器 #${e.node_id}` : '—')
  const inbKey = `${e.node_id}:${e.inbound}`
  const inboundLabel =
    e.inbound_name ||
    inboundNameMap.get(inbKey) ||
    e.inbound ||
    '—'
  const inboundProto = (inboundProtoMap.get(inbKey) || '').toLowerCase()
  const isSnell =
    inboundProto === 'snell' ||
    e.inbound.toLowerCase().includes('snell') ||
    inboundLabel.toLowerCase().includes('snell')

  const parsedSource = parseSourceAddress(e.source || '')
  const relayNodeName = infrastructureLabel(e) || (parsedSource.host
    ? relayIPByTargetNode?.get(e.node_id)?.get(normalizeAccessIP(parsedSource.host))
    : undefined)
  const destDisplay = e.destination || e.dest_ip || '—'
  const destCopyValue = e.destination || e.dest_ip || ''
  const destTooltip = e.dest_ip
    ? e.destination && e.destination !== e.dest_ip
      ? `${e.destination}（IP: ${e.dest_ip}），点击复制`
      : `IP: ${e.dest_ip}，点击复制`
    : destCopyValue
      ? `${destDisplay}，点击复制`
      : undefined

  return (
    <TableRow>
      <TableCell
        className="tabular-mono whitespace-nowrap text-[11px] leading-snug text-muted-foreground"
        title={e.time > 0 ? fmtTime(e.time, 'full') : undefined}
      >
        {e.time > 0 ? (
          <>
            <div>{fmtTime(e.time, 'md')}</div>
            <div>{fmtTime(e.time, 'hm')}</div>
          </>
        ) : (
          '—'
        )}
      </TableCell>
      <TableCell className="align-top">
        <div className="break-words text-[12px] font-medium leading-snug text-foreground" title={nodeLabel}>
          {nodeLabel}
        </div>
        <div
          className="break-words text-[11px] leading-snug text-muted-foreground"
          title={e.inbound ? `${inboundLabel}（${e.inbound}）` : inboundLabel}
        >
          {inboundLabel}
        </div>
      </TableCell>
      <TableCell className="align-top" data-access-cell="source">
        {parsedSource.host ? (
          <div className="flex flex-col items-start gap-1">
            {relayNodeName ? (
              <button
                type="button"
                onClick={() => copyAccessField(e.source, '来源地址')}
                title={`经 ${relayNodeName} 转发（${e.source}），点击复制`}
                className="group -mx-1 -my-0.5 inline-flex max-w-full cursor-pointer flex-col items-start rounded px-1 py-0.5 text-left transition-colors hover:bg-muted/80"
              >
                <span className="text-[12px] font-medium leading-snug text-foreground">
                  经 {relayNodeName} 转发
                </span>
                <span className="tabular-mono break-all [overflow-wrap:anywhere] text-[11px] leading-tight text-muted-foreground">
                  {parsedSource.host}
                  <Copy className="ml-1 inline size-3 align-[-2px] text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100" />
                </span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => copyAccessField(e.source, '来源地址')}
                title={`点击复制：${e.source}`}
                className="group -mx-1 -my-0.5 inline-flex max-w-full cursor-pointer flex-col items-start rounded px-1 py-0.5 text-left transition-colors hover:bg-muted/80"
              >
                <span className="tabular-mono break-all [overflow-wrap:anywhere] text-[12px] leading-snug text-foreground">
                  {parsedSource.host}
                  <Copy className="ml-1 inline size-3 align-[-2px] text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100" />
                </span>
                {parsedSource.port && (
                  <span className="tabular-mono text-[11px] leading-tight text-muted-foreground">
                    端口 {parsedSource.port}
                  </span>
                )}
              </button>
            )}
            {!relayNodeName && onBlockSourceIP && (
              <button
                type="button"
                onClick={() => onBlockSourceIP(parsedSource.host)}
                className="inline-flex cursor-pointer items-center gap-1 rounded px-1 py-0.5 text-[11px] font-medium text-destructive hover:bg-destructive-soft"
              >
                <ShieldBan className="size-3" />
                屏蔽此 IP
              </button>
            )}
          </div>
        ) : (
          <span
            className="inline-flex items-center gap-1 tabular-mono text-[12px] text-muted-foreground"
            title={isSnell ? SNELL_EMPTY_SOURCE_HINT : undefined}
          >
            <span>—</span>
            {isSnell && (
              <Info
                className="size-3.5 shrink-0 text-muted-foreground/70"
                aria-label={SNELL_EMPTY_SOURCE_HINT}
              />
            )}
          </span>
        )}
      </TableCell>
      <TableCell className="align-top" data-access-cell="destination">
        <div className="flex flex-wrap items-start gap-1.5 min-w-0">
          {destCopyValue ? (
            <button
              type="button"
              onClick={() => copyAccessField(destCopyValue, '目标地址')}
              title={destTooltip}
              className="group -mx-1 -my-0.5 inline max-w-full cursor-pointer rounded px-1 py-0.5 text-left transition-colors hover:bg-muted/80"
            >
              <span
                title={destTooltip}
                className="tabular-mono break-all [overflow-wrap:anywhere] text-[12px] leading-snug text-foreground"
              >
                {destDisplay}
                <Copy className="ml-1 inline size-3 align-[-2px] text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100" />
              </span>
            </button>
          ) : (
            <span className="tabular-mono text-[12px] text-muted-foreground">—</span>
          )}
          {e.action === 'block' && (
            <Badge variant="destructive" className="shrink-0 px-1.5 py-0 text-[10px]">
              拦截
            </Badge>
          )}
          {e.action === 'log' && (
            <Badge variant="info" className="shrink-0 px-1.5 py-0 text-[10px]">
              记录
            </Badge>
          )}
          {e.protocol && (
            <Badge variant="warning" className="shrink-0 px-1.5 py-0 text-[10px]">
              协议：{formatAccessProtocol(e.protocol)}
            </Badge>
          )}
        </div>
      </TableCell>
      <TableCell className="whitespace-nowrap align-top">
        <Badge variant="default" className="tabular-mono px-1.5 py-0 text-[10px]">
          {(e.network || 'tcp').toUpperCase()}
        </Badge>
      </TableCell>
      <TableCell className="tabular-mono whitespace-nowrap text-right align-top text-[12px] leading-snug">
        <div className="text-[var(--chart-up)]">↑ {fmtBytes(e.up)}</div>
        <div className="text-[var(--chart-down)]">↓ {fmtBytes(e.down)}</div>
      </TableCell>
      <TableCell className="tabular-mono whitespace-nowrap text-right align-top text-[12px] text-muted-foreground">
        {fmtDurationMs(e.duration_ms)}
      </TableCell>
    </TableRow>
  )
}

export function AccessDomainView({
  userId,
  domains,
  expandedDomain,
  onToggleExpand,
  fromSec,
  toSec,
  selectedNodeId,
  nodeNameMap,
  relayIPByTargetNode,
  inboundNameMap,
  inboundProtoMap,
  onBlockSourceIP,
}: {
  userId: number
  domains: UserAccessDomainItem[]
  expandedDomain: string | null
  onToggleExpand: (domain: string | null) => void
  fromSec: number
  toSec: number
  selectedNodeId?: number
  nodeNameMap: Map<number, string>
  relayIPByTargetNode?: Map<number, Map<string, string>>
  inboundNameMap: Map<string, string>
  inboundProtoMap: Map<string, string>
  onBlockSourceIP?: (ip: string) => void
}) {
  if (domains.length === 0) {
    return (
      <CardContent className="p-0">
        <EmptyState
          icon={<Globe />}
          title="暂无域名访问记录"
          description="所选时间段与筛选条件下没有访问日志，可切换时间范围或检查入站是否开启「访问日志」。"
        />
      </CardContent>
    )
  }

  return (
    <>
      <div className="hidden md:block">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-8 pr-0" />
              <TableHead className="w-[30%]">域名</TableHead>
              <TableHead className="w-[10%] whitespace-nowrap text-right">次数</TableHead>
              <TableHead className="w-[20%] whitespace-nowrap text-right">上行 / 下行</TableHead>
              <TableHead className="w-[18%] whitespace-nowrap">首次访问</TableHead>
              <TableHead className="w-[18%] whitespace-nowrap">最近访问</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {domains.map((d) => {
              const isExpanded = expandedDomain === d.domain
              return (
                <Fragment key={d.domain}>
                  <TableRow
                    className="cursor-pointer"
                    onClick={() => onToggleExpand(isExpanded ? null : d.domain)}
                  >
                    <TableCell className="pr-0">
                      {isExpanded ? (
                        <ChevronDown className="size-4 text-muted-foreground" />
                      ) : (
                        <ChevronRight className="size-4 text-muted-foreground" />
                      )}
                    </TableCell>
                    <TableCell>
                      <span
                        className="tabular-mono block truncate font-semibold text-foreground"
                        title={d.domain}
                      >
                        {d.domain}
                      </span>
                    </TableCell>
                    <TableCell className="tabular-mono whitespace-nowrap text-right font-semibold">
                      {d.count}
                    </TableCell>
                    <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px] leading-snug">
                      <div className="text-[var(--chart-up)]">↑ {fmtBytes(d.up)}</div>
                      <div className="text-[var(--chart-down)]">↓ {fmtBytes(d.down)}</div>
                    </TableCell>
                    <TableCell
                      className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground"
                      title={d.first > 0 ? fmtTime(d.first, 'full') : undefined}
                    >
                      {fmtAccessTime(d.first)}
                    </TableCell>
                    <TableCell
                      className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground"
                      title={d.last > 0 ? fmtTime(d.last, 'full') : undefined}
                    >
                      {fmtAccessTime(d.last)}
                    </TableCell>
                  </TableRow>
                  {isExpanded && (
                    <TableRow className="bg-muted/25 hover:bg-muted/25">
                      <TableCell colSpan={6} className="p-3.5">
                        <DomainDetailSubpanel
                          userId={userId}
                          domain={d.domain}
                          from={fromSec}
                          to={toSec}
                          nodeId={selectedNodeId}
                          nodeNameMap={nodeNameMap}
                          relayIPByTargetNode={relayIPByTargetNode}
                          inboundNameMap={inboundNameMap}
                          inboundProtoMap={inboundProtoMap}
                          onBlockSourceIP={onBlockSourceIP}
                        />
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              )
            })}
          </TableBody>
        </Table>
      </div>
      <div className="flex flex-col gap-2.5 p-3 md:hidden">
        {domains.map((d) => (
          <div
            key={d.domain}
            className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/30 p-3"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="tabular-mono truncate text-[13px] font-semibold text-foreground">
                {d.domain}
              </span>
              <Badge variant="default" className="tabular-mono shrink-0">
                {d.count} 次
              </Badge>
            </div>
            <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
              <span>
                ↑ {fmtBytes(d.up)} · ↓ {fmtBytes(d.down)}
              </span>
              <span>{fmtAccessTime(d.last)}</span>
            </div>
          </div>
        ))}
      </div>
    </>
  )
}
