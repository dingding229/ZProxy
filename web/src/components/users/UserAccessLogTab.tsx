import { Fragment, useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Globe,
  Info,
  RefreshCw,
  Search,
} from 'lucide-react'
import { toast } from 'sonner'
import type { NodeItem } from '@/api/nodes'
import { getUserAccessExportURL, useUserAccess } from '@/api/users'
import type { Inbound, UserAccessEntry, UserAccessGroupBy } from '@/api/types'
import { fmtBytes, fmtDuration, fmtTime } from '@/lib/format'
import { getInboundDisplayName } from '@/lib/protocols'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { SegmentedControl } from '@/components/ui/tabs'
import { AccessStatsPanel } from '@/components/access/AccessStatsPanel'

type AccessLogViewMode = UserAccessGroupBy | 'stats'

type TimePreset = '1h' | '24h' | '7d' | 'custom'

export interface AssignedInboundItem {
  nodeId: number
  nodeName: string
  inbound: Inbound
  planNames: string[]
}

interface UserAccessLogTabProps {
  userId: number
  assignedInbounds: AssignedInboundItem[]
  nodes: NodeItem[]
}

function fmtAccessTime(unixSec: number): string {
  if (!unixSec || unixSec <= 0) return '—'
  return `${fmtTime(unixSec, 'md')} ${fmtTime(unixSec, 'hm')}`
}

function fmtDurationMs(ms: number): string {
  if (!ms || ms < 0) return '—'
  if (ms < 1000) return `${ms}ms`
  return fmtDuration(Math.round(ms / 1000))
}

function toDatetimeLocalValue(unixSec: number): string {
  const d = new Date(unixSec * 1000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function parseDatetimeLocal(val: string): number {
  if (!val) return 0
  const ms = Date.parse(val)
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : 0
}

function parseSourceAddress(raw: string): { host: string; port: string } {
  const s = raw.trim()
  if (!s) return { host: '', port: '' }
  if (s.startsWith('[')) {
    const closeIdx = s.indexOf(']')
    if (closeIdx > 1) {
      const host = s.slice(1, closeIdx)
      const rest = s.slice(closeIdx + 1)
      const port = rest.startsWith(':') ? rest.slice(1) : ''
      return { host, port }
    }
  }
  const firstColon = s.indexOf(':')
  const lastColon = s.lastIndexOf(':')
  if (firstColon > 0 && firstColon === lastColon) {
    return { host: s.slice(0, lastColon), port: s.slice(lastColon + 1) }
  }
  return { host: s, port: '' }
}

function copyAccessField(value: string, label: string) {
  if (!value) return
  void navigator.clipboard
    .writeText(value)
    .then(() => toast.success(`已复制${label}`))
    .catch(() => toast.error('复制失败，请手动选中复制'))
}

function AccessEntriesTable({
  rows,
  nodeNameMap,
  inboundNameMap,
  inboundProtoMap,
}: {
  rows: UserAccessEntry[]
  nodeNameMap: Map<number, string>
  inboundNameMap: Map<string, string>
  inboundProtoMap: Map<string, string>
}) {
  return (
    <div className="overflow-x-auto">
      <Table className="min-w-[700px]">
        <TableHeader>
          <TableRow>
            <TableHead className="w-[8%] whitespace-nowrap">时间</TableHead>
            <TableHead className="w-[16%]">节点 / 入站</TableHead>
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
              inboundNameMap={inboundNameMap}
              inboundProtoMap={inboundProtoMap}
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
  inboundNameMap,
  inboundProtoMap,
}: {
  userId: number
  domain: string
  from: number
  to: number
  nodeId?: number
  nodeNameMap: Map<number, string>
  inboundNameMap: Map<string, string>
  inboundProtoMap: Map<string, string>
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
          inboundNameMap={inboundNameMap}
          inboundProtoMap={inboundProtoMap}
        />
      </div>
    </div>
  )
}

function AccessEntryRow({
  entry: e,
  nodeNameMap,
  inboundNameMap,
  inboundProtoMap,
}: {
  entry: UserAccessEntry
  nodeNameMap: Map<number, string>
  inboundNameMap: Map<string, string>
  inboundProtoMap: Map<string, string>
}) {
  const nodeLabel = e.node_name || nodeNameMap.get(e.node_id) || (e.node_id ? `节点 #${e.node_id}` : '—')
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
        ) : (
          <span
            className="inline-flex items-center gap-1 tabular-mono text-[12px] text-muted-foreground"
            title={isSnell ? 'Snell 审计无法获取客户端来源地址' : undefined}
          >
            <span>—</span>
            {isSnell && (
              <Info
                className="size-3.5 shrink-0 text-muted-foreground/70"
                aria-label="Snell 审计无法获取客户端来源地址"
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

export function UserAccessLogTab({ userId, assignedInbounds, nodes }: UserAccessLogTabProps) {
  const [view, setView] = useState<AccessLogViewMode>('domain')
  const [timePreset, setTimePreset] = useState<TimePreset>('24h')
  const [anchorNowSec, setAnchorNowSec] = useState(() => Math.floor(Date.now() / 1000))
  const [customFrom, setCustomFrom] = useState(() => toDatetimeLocalValue(Math.floor(Date.now() / 1000) - 86400))
  const [customTo, setCustomTo] = useState(() => toDatetimeLocalValue(Math.floor(Date.now() / 1000)))
  const [filterNode, setFilterNode] = useState('all')
  const [keywordInput, setKeywordInput] = useState('')
  const [keyword, setKeyword] = useState('')
  const [cursor, setCursor] = useState('')
  const [expandedDomain, setExpandedDomain] = useState<string | null>(null)

  const nodeNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const n of nodes) m.set(n.id, n.name)
    return m
  }, [nodes])

  const inboundNameMap = useMemo(() => {
    const m = new Map<string, string>()
    for (const item of assignedInbounds) {
      m.set(`${item.nodeId}:${item.inbound.tag}`, getInboundDisplayName(item.inbound))
    }
    return m
  }, [assignedInbounds])

  const inboundProtoMap = useMemo(() => {
    const m = new Map<string, string>()
    for (const item of assignedInbounds) {
      m.set(`${item.nodeId}:${item.inbound.tag}`, item.inbound.protocol)
    }
    return m
  }, [assignedInbounds])

  const disabledAccessInbounds = useMemo(
    () => assignedInbounds.filter((it) => !it.inbound.access_log),
    [assignedInbounds],
  )

  const { fromSec, toSec } = useMemo(() => {
    if (timePreset === 'custom') {
      const f = parseDatetimeLocal(customFrom)
      const t = parseDatetimeLocal(customTo)
      return {
        fromSec: f > 0 ? f : anchorNowSec - 86400,
        toSec: t > 0 ? t : anchorNowSec,
      }
    }
    const delta = timePreset === '1h' ? 3600 : timePreset === '7d' ? 7 * 86400 : 86400
    return { fromSec: anchorNowSec - delta, toSec: anchorNowSec }
  }, [timePreset, customFrom, customTo, anchorNowSec])

  const selectedNodeId = filterNode !== 'all' ? Number(filterNode) : undefined

  const queryParams = useMemo(
    () => ({
      from: fromSec,
      to: toSec,
      node_id: selectedNodeId,
      keyword: keyword.trim() || undefined,
      group_by: (view === 'stats' ? 'domain' : view) as UserAccessGroupBy,
      limit: 100,
      cursor: view === 'none' && cursor ? cursor : undefined,
    }),
    [fromSec, toSec, selectedNodeId, keyword, view, cursor],
  )

  const accessQ = useUserAccess(userId, queryParams, { enabled: view !== 'stats' })

  const exportUrl = useMemo(
    () =>
      getUserAccessExportURL(userId, {
        from: fromSec,
        to: toSec,
        node_id: selectedNodeId,
        keyword: keyword.trim() || undefined,
      }),
    [userId, fromSec, toSec, selectedNodeId, keyword],
  )

  const domains = accessQ.data?.domains ?? []
  const entries = accessQ.data?.entries ?? []
  const partialNodes = accessQ.data?.partial_nodes ?? []
  const truncated = Boolean(accessQ.data?.truncated)
  const nextCursor = accessQ.data?.next_cursor ?? ''

  const handleRefresh = () => {
    setAnchorNowSec(Math.floor(Date.now() / 1000))
    setCursor('')
    void accessQ.refetch()
  }

  return (
    <div className="flex flex-col gap-4">
      {/* 未开启访问日志的入站提示 */}
      {disabledAccessInbounds.length > 0 && (
        <div className="flex items-start gap-2.5 rounded-[10px] border border-primary/30 bg-primary-soft px-4 py-3 text-[12px] text-primary-ink">
          <Info className="mt-0.5 size-4 shrink-0" />
          <div className="flex flex-col gap-1">
            <div className="font-semibold">
              该用户有 {disabledAccessInbounds.length} 个可用入站尚未开启「访问日志」
            </div>
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 opacity-90">
              <span>未开启访问日志的入站不会产生访问记录，可前往入站详情开启：</span>
              {disabledAccessInbounds.slice(0, 6).map((it) => (
                <Link
                  key={`${it.nodeId}-${it.inbound.id}`}
                  to="/inbounds/$inboundId"
                  params={{ inboundId: String(it.inbound.id) }}
                  className="font-medium underline"
                >
                  {getInboundDisplayName(it.inbound)}
                </Link>
              ))}
              {disabledAccessInbounds.length > 6 && (
                <span>等 {disabledAccessInbounds.length} 个</span>
              )}
            </div>
          </div>
        </div>
      )}

      {/* 节点离线 / 部分响应提示 */}
      {partialNodes.length > 0 && (
        <div className="flex items-center gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft px-4 py-2.5 text-[12px] text-warning">
          <AlertTriangle className="size-4 shrink-0" />
          <span>
            部分节点离线或未响应（
            {partialNodes.map((nid) => nodeNameMap.get(nid) ?? `节点 #${nid}`).join('、')}
            ），访问记录可能不完整
          </span>
        </div>
      )}

      {/* 扫描截断提示 */}
      {truncated && (
        <div className="flex items-center gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft px-4 py-2.5 text-[12px] text-warning">
          <AlertTriangle className="size-4 shrink-0" />
          <span>
            单次扫描已达到上限（200 MB 或 5 秒），当前仅展示部分结果，请缩小时间范围或输入关键词筛选。
          </span>
        </div>
      )}

      <Card>
        <CardHeader className="flex-wrap gap-3">
          <div>
            <CardTitle>访问记录</CardTitle>
            <CardDescription>
              按需向节点查询本地访问日志，支持按注册域名汇总或查看逐条连接明细
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <SegmentedControl
              value={view}
              onChange={(v) => {
                setView(v as AccessLogViewMode)
                setCursor('')
                setExpandedDomain(null)
              }}
              items={[
                { value: 'domain', label: '按域名' },
                { value: 'none', label: '明细' },
                { value: 'stats', label: '统计' },
              ]}
            />
            <a
              href={exportUrl}
              download
              className="inline-flex h-[32px] items-center gap-1.5 rounded-[6px] border border-border bg-card px-2.5 text-[12px] font-medium text-foreground no-underline transition-colors hover:bg-accent"
            >
              <Download className="size-3.5" />
              导出 CSV
            </a>
            <Button
              variant="outline"
              size="xs"
              onClick={handleRefresh}
              disabled={accessQ.isFetching}
            >
              <RefreshCw className={accessQ.isFetching ? 'animate-spin' : ''} />
              刷新
            </Button>
          </div>
        </CardHeader>

        {/* 筛选栏 */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-border px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <SegmentedControl
              value={timePreset}
              onChange={(v) => {
                setTimePreset(v as TimePreset)
                setAnchorNowSec(Math.floor(Date.now() / 1000))
                setCursor('')
              }}
              items={[
                { value: '1h', label: '1 小时' },
                { value: '24h', label: '24 小时' },
                { value: '7d', label: '7 天' },
                { value: 'custom', label: '自定义' },
              ]}
            />
            <Select
              value={filterNode}
              onChange={(v) => {
                setFilterNode(v)
                setCursor('')
              }}
              options={[
                { value: 'all', label: '全部节点' },
                ...nodes.map((n) => ({
                  value: String(n.id),
                  label: n.online ? n.name : `${n.name}（离线）`,
                })),
              ]}
              ariaLabel="按节点筛选访问记录"
            />
            <form
              className="flex items-center gap-1.5"
              onSubmit={(e) => {
                e.preventDefault()
                setKeyword(keywordInput)
                setCursor('')
              }}
            >
              <div className="relative w-[200px]">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={keywordInput}
                  onChange={(e) => {
                    setKeywordInput(e.target.value)
                    if (e.target.value === '') {
                      setKeyword('')
                      setCursor('')
                    }
                  }}
                  placeholder="筛选域名或 IP…"
                  className="h-[34px] pl-8 text-[13px]"
                />
              </div>
              <Button type="submit" variant="outline" size="sm">
                查询
              </Button>
            </form>
          </div>
          <span className="tabular-mono text-[12px] text-muted-foreground">
            {view === 'domain' ? `${domains.length} 个域名` : `${entries.length} 条记录`}
          </span>
        </div>

        {timePreset === 'custom' && (
          <div className="flex flex-wrap items-center gap-2 border-b border-border bg-muted/40 px-4 py-2.5 text-[12px]">
            <span className="text-muted-foreground">时间范围：</span>
            <Input
              type="datetime-local"
              value={customFrom}
              onChange={(e) => {
                setCustomFrom(e.target.value)
                setCursor('')
              }}
              className="tabular-mono h-[32px] w-[190px] text-[12px]"
              aria-label="开始时间"
            />
            <span className="text-muted-foreground">至</span>
            <Input
              type="datetime-local"
              value={customTo}
              onChange={(e) => {
                setCustomTo(e.target.value)
                setCursor('')
              }}
              className="tabular-mono h-[32px] w-[190px] text-[12px]"
              aria-label="结束时间"
            />
          </div>
        )}

        {view === 'stats' ? (
          <CardContent>
            <AccessStatsPanel
              params={{
                user_id: userId,
                node_id: selectedNodeId,
                from: fromSec,
                to: toSec,
              }}
            />
          </CardContent>
        ) : accessQ.isLoading ? (
          <CardContent className="flex flex-col gap-2.5">
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </CardContent>
        ) : accessQ.isError ? (
          <CardContent>
            <ErrorState
              title="查询访问记录失败"
              message={accessQ.error instanceof Error ? accessQ.error.message : '请稍后重试'}
              onRetry={() => void accessQ.refetch()}
            />
          </CardContent>
        ) : view === 'domain' ? (
          domains.length === 0 ? (
            <CardContent className="p-0">
              <EmptyState
                icon={<Globe />}
                title="暂无域名访问记录"
                description="所选时间段与筛选条件下没有访问日志，可切换时间范围或检查入站是否开启「访问日志」。"
              />
            </CardContent>
          ) : (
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
                            onClick={() => setExpandedDomain(isExpanded ? null : d.domain)}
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
                            <TableCell className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground" title={d.first > 0 ? fmtTime(d.first, 'full') : undefined}>
                              {fmtAccessTime(d.first)}
                            </TableCell>
                            <TableCell className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground" title={d.last > 0 ? fmtTime(d.last, 'full') : undefined}>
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
                                  inboundNameMap={inboundNameMap}
                                  inboundProtoMap={inboundProtoMap}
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
        ) : entries.length === 0 ? (
          <CardContent className="p-0">
            <EmptyState
              icon={<Globe />}
              title="暂无访问明细"
              description="所选时间段与筛选条件下没有访问连接记录。"
            />
          </CardContent>
        ) : (
          <>
            <div className="hidden md:block">
              <AccessEntriesTable
                rows={entries}
                nodeNameMap={nodeNameMap}
                inboundNameMap={inboundNameMap}
                inboundProtoMap={inboundProtoMap}
              />
            </div>
            <div className="flex flex-col gap-2.5 p-3 md:hidden">
              {entries.map((e, idx) => {
                const nodeLabel = e.node_name || nodeNameMap.get(e.node_id) || `#${e.node_id}`
                const inbKey = `${e.node_id}:${e.inbound}`
                const inboundLabel = e.inbound_name || inboundNameMap.get(inbKey) || e.inbound || '—'
                const inboundProto = (inboundProtoMap.get(inbKey) || '').toLowerCase()
                const isSnell =
                  inboundProto === 'snell' ||
                  e.inbound.toLowerCase().includes('snell') ||
                  inboundLabel.toLowerCase().includes('snell')
                const parsedSource = parseSourceAddress(e.source || '')
                const destDisplay = e.destination || e.dest_ip || '—'
                const destCopyValue = e.destination || e.dest_ip || ''
                return (
                  <div
                    key={`${e.time}-${e.node_id}-${e.destination}-${idx}`}
                    className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/30 p-3"
                  >
                    <div className="flex items-start justify-between gap-2">
                      {destCopyValue ? (
                        <button
                          type="button"
                          onClick={() => copyAccessField(destCopyValue, '目标地址')}
                          className="tabular-mono min-w-0 flex-1 break-all [overflow-wrap:anywhere] text-left text-[12px] font-semibold text-foreground"
                        >
                          {destDisplay}
                        </button>
                      ) : (
                        <span className="tabular-mono text-[12px] font-semibold text-muted-foreground">—</span>
                      )}
                      <div className="flex shrink-0 items-center gap-1">
                        {e.action === 'block' && (
                          <Badge variant="destructive" className="px-1.5 py-0 text-[10px]">
                            拦截
                          </Badge>
                        )}
                        {e.action === 'log' && (
                          <Badge variant="info" className="px-1.5 py-0 text-[10px]">
                            记录
                          </Badge>
                        )}
                        <Badge variant="default" className="tabular-mono">
                          {(e.network || 'tcp').toUpperCase()}
                        </Badge>
                      </div>
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      <span>来源：</span>
                      {parsedSource.host ? (
                        <button
                          type="button"
                          onClick={() => copyAccessField(e.source, '来源地址')}
                          className="tabular-mono break-all [overflow-wrap:anywhere] text-left text-foreground underline-offset-2 hover:underline"
                        >
                          {parsedSource.host}
                          {parsedSource.port ? ` · ${parsedSource.port}` : ''}
                        </button>
                      ) : (
                        <span
                          className="tabular-mono"
                          title={isSnell ? 'Snell 审计无法获取客户端来源地址' : undefined}
                        >
                          —{isSnell ? '（Snell 无来源地址）' : ''}
                        </span>
                      )}
                    </div>
                    <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                      <span className="break-words">
                        {nodeLabel} · {inboundLabel}
                      </span>
                      <span className="tabular-mono shrink-0">
                        {fmtAccessTime(e.time)}
                      </span>
                    </div>
                    <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                      <span>
                        ↑ {fmtBytes(e.up)} · ↓ {fmtBytes(e.down)}
                      </span>
                      <span>{fmtDurationMs(e.duration_ms)}</span>
                    </div>
                  </div>
                )
              })}
            </div>

            {(cursor || nextCursor) && (
              <div className="flex items-center justify-end gap-2 border-t border-border px-4 py-3">
                {cursor && (
                  <Button variant="outline" size="xs" onClick={() => setCursor('')}>
                    返回首页
                  </Button>
                )}
                {nextCursor && (
                  <Button variant="outline" size="xs" onClick={() => setCursor(nextCursor)}>
                    下一页 →
                  </Button>
                )}
              </div>
            )}
          </>
        )}
      </Card>
    </div>
  )
}
