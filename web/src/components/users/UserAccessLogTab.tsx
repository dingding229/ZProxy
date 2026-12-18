import { infrastructureLabel } from '@/lib/connDisplay'
import { useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import {
  AlertTriangle,
  Download,
  Globe,
  Info,
  RefreshCw,
  Search,
  ShieldBan,
} from 'lucide-react'
import { useForwards } from '@/api/forwards'
import type { NodeItem } from '@/api/nodes'
import { getUserAccessExportURL, useUserAccess } from '@/api/users'
import type { Inbound, UserAccessGroupBy } from '@/api/types'
import { fmtBytes } from '@/lib/format'
import { getInboundDisplayName } from '@/lib/protocols'
import { formatSniffProtocol as formatAccessProtocol } from '@/lib/sniffProtocols'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { SegmentedControl } from '@/components/ui/tabs'
import { AccessStatsPanel } from '@/components/access/AccessStatsPanel'
import { IPBlockAddDialog } from '@/components/ipblocks/IPBlockAddDialog'
import { AccessDomainView, AccessEntriesTable } from './UserAccessLogTable'
import {
  buildRelayIPByTargetNode,
  copyAccessField,
  fmtAccessTime,
  fmtDurationMs,
  normalizeAccessIP,
  parseDatetimeLocal,
  parseSourceAddress,
  SNELL_EMPTY_SOURCE_HINT,
  toDatetimeLocalValue,
} from './userAccessLogUtils'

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
  const [blockSourceIP, setBlockSourceIP] = useState<string | null>(null)

  const nodeNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const n of nodes) m.set(n.id, n.name)
    return m
  }, [nodes])

  const forwardsQ = useForwards()
  const relayIPByTargetNode = useMemo(
    () => buildRelayIPByTargetNode(nodes, forwardsQ.data?.forwards ?? []),
    [nodes, forwardsQ.data?.forwards],
  )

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
    const nextSec = Math.floor(Date.now() / 1000)
    const sameSec = nextSec === anchorNowSec
    setAnchorNowSec(nextSec)
    setCursor('')
    if (view !== 'stats' && sameSec) {
      void accessQ.refetch()
    }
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
            部分服务器离线或未响应（
            {partialNodes.map((nid) => nodeNameMap.get(nid) ?? `服务器 #${nid}`).join('、')}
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
              按需向服务器查询本地访问日志，支持按注册域名汇总或查看逐条连接明细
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
                { value: 'all', label: '全部服务器' },
                ...nodes.map((n) => ({
                  value: String(n.id),
                  label: n.online ? n.name : `${n.name}（离线）`,
                })),
              ]}
              ariaLabel="按服务器筛选访问记录"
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
          {view !== 'stats' && (
            <span className="tabular-mono text-[12px] text-muted-foreground">
              {view === 'domain' ? `${domains.length} 个域名` : `${entries.length} 条记录`}
            </span>
          )}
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
          <AccessDomainView
            userId={userId}
            domains={domains}
            expandedDomain={expandedDomain}
            onToggleExpand={setExpandedDomain}
            fromSec={fromSec}
            toSec={toSec}
            selectedNodeId={selectedNodeId}
            nodeNameMap={nodeNameMap}
            relayIPByTargetNode={relayIPByTargetNode}
            inboundNameMap={inboundNameMap}
            inboundProtoMap={inboundProtoMap}
            onBlockSourceIP={setBlockSourceIP}
          />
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
                relayIPByTargetNode={relayIPByTargetNode}
                inboundNameMap={inboundNameMap}
                inboundProtoMap={inboundProtoMap}
                onBlockSourceIP={setBlockSourceIP}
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
                const relayNodeName = infrastructureLabel(e) || (parsedSource.host
                  ? relayIPByTargetNode.get(e.node_id)?.get(normalizeAccessIP(parsedSource.host))
                  : undefined)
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
                        {e.protocol && (
                          <Badge variant="warning" className="px-1.5 py-0 text-[10px]">
                            协议：{formatAccessProtocol(e.protocol)}
                          </Badge>
                        )}
                        <Badge variant="default" className="tabular-mono">
                          {(e.network || 'tcp').toUpperCase()}
                        </Badge>
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                      <div>
                        <span>来源：</span>
                        {parsedSource.host ? (
                          relayNodeName ? (
                            <button
                              type="button"
                              onClick={() => copyAccessField(e.source, '来源地址')}
                              className="break-all [overflow-wrap:anywhere] text-left text-foreground underline-offset-2 hover:underline"
                            >
                              经 {relayNodeName} 转发（{parsedSource.host}）
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => copyAccessField(e.source, '来源地址')}
                              className="tabular-mono break-all [overflow-wrap:anywhere] text-left text-foreground underline-offset-2 hover:underline"
                            >
                              {parsedSource.host}
                              {parsedSource.port ? ` · ${parsedSource.port}` : ''}
                            </button>
                          )
                        ) : (
                          <span
                            className="tabular-mono"
                            title={isSnell ? SNELL_EMPTY_SOURCE_HINT : undefined}
                          >
                            —{isSnell ? '（多来源或旧记录）' : ''}
                          </span>
                        )}
                      </div>
                      {parsedSource.host && !relayNodeName && (
                        <button
                          type="button"
                          onClick={() => setBlockSourceIP(parsedSource.host)}
                          className="inline-flex cursor-pointer items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium text-destructive hover:bg-destructive-soft"
                        >
                          <ShieldBan className="size-3" />
                          屏蔽此 IP
                        </button>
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

      <IPBlockAddDialog
        open={blockSourceIP !== null}
        onOpenChange={(open) => {
          if (!open) setBlockSourceIP(null)
        }}
        initialPrefix={blockSourceIP ?? ''}
        defaultDurationMin={1440}
      />
    </div>
  )
}
