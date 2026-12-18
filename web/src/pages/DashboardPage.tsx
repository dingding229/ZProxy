import { localDay } from '@/lib/planExpiry'
import { useMemo, useState, type ReactNode } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { AlertCircle, Plus, RefreshCw, Server } from 'lucide-react'
import { useNodes } from '@/api/nodes'
import { useSystemUpdate } from '@/api/systemUpdate'
import { useForwards } from '@/api/forwards'
import { useUsers } from '@/api/users'
import { useCertificates } from '@/api/certificates'
import { useProbeMatrix } from '@/api/probes'
import { useTrafficServers } from '@/api/traffic'
import { useStatsOverview, useStatsSubNodes, useStatsTraffic } from '@/api/stats'
import type { SubNodeStatsRange } from '@/api/types/stats'
import {
  aggregateProtocolShares,
  findTightestQuotaNode,
  sortExpiryAndQuotaEntries,
  summarizeProbeQualityByNode,
  summarizeProbeQualityByTarget,
  type ExpiryAndQuotaEntry,
} from '@/lib/dashboard'
import { fmtBytes, fmtPct, fmtTime } from '@/lib/format'
import { useErrorLogsSummary } from '@/api/systemLogs'
import { RAW_SESSION_HINT, rawSessionCount, getNodeConnectionState } from '@/lib/nodeStatus'
import { buildSnellNftAttentionItems } from '@/lib/snellNftAlert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { SlowLoadHint } from '@/components/ui/slow-load-hint'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { SegmentedControl } from '@/components/ui/tabs'
import { AreaChart, type SeriesPoint } from '@/components/charts/AreaChart'
import { chooseByteUnit, fillTrafficSeries } from '@/components/charts/nice-ticks'
import { CreateNodeDialog } from '@/components/CreateNodeDialog'
import { UpdateNoticeDialog } from '@/components/UpdateNoticeDialog'
import { DashboardKpiRow } from './dashboard/DashboardKpiRow'
import {
  DashboardAttentionAndUsers,
  type AttentionItem,
} from './dashboard/DashboardAttentionAndUsers'
import { DashboardUsageRankRow } from './dashboard/DashboardUsageRankRow'
import { DashboardInsightsRow } from './dashboard/DashboardInsightsRow'

type TrafficRangeKey = '24h' | '7d' | '30d'

const TRAFFIC_RANGE_OPTIONS: Array<{ value: TrafficRangeKey; label: string }> = [
  { value: '24h', label: '24 小时' },
  { value: '7d', label: '7 天' },
  { value: '30d', label: '30 天' },
]

function mapUsageRangeToServersParam(range: SubNodeStatsRange): string {
  if (range === 'today') return 'today'
  if (range === '7d') return '7d'
  return 'this_month'
}

export function DashboardPage() {
  const navigate = useNavigate()
  const [createOpen, setCreateOpen] = useState(false)
  const [updateOpen, setUpdateOpen] = useState(false)
  const [trafficRange, setTrafficRange] = useState<TrafficRangeKey>('24h')
  const [usageRange, setUsageRange] = useState<SubNodeStatsRange>('today')

  const nodesQ = useNodes()
  const sysUpdateQ = useSystemUpdate()
  const overviewQ = useStatsOverview()
  const forwardsQ = useForwards()
  const usersQ = useUsers()
  const certsQ = useCertificates()
  const probeMatrixQ = useProbeMatrix()

  const trafficParams = useMemo(() => {
    const nowSec = Math.floor(Date.now() / 1000)
    if (trafficRange === '24h') {
      return { granularity: 'hour' as const }
    }
    const days = trafficRange === '7d' ? 7 : 30
    return {
      granularity: 'day' as const,
      from: nowSec - days * 86400,
      to: nowSec,
    }
  }, [trafficRange])

  const trafficQ = useStatsTraffic(trafficParams, { refetchInterval: 30_000 })
  const serversQ = useTrafficServers({ range: mapUsageRangeToServersParam(usageRange) })
  const subNodesQ = useStatsSubNodes(usageRange)

  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const overview = overviewQ.data
  const forwards = useMemo(() => forwardsQ.data?.forwards ?? [], [forwardsQ.data?.forwards])
  const users = useMemo(() => usersQ.data?.users ?? [], [usersQ.data?.users])
  const certs = useMemo(() => certsQ.data ?? [], [certsQ.data])
  const sysUpdate = sysUpdateQ.data

  const onlineNodes = useMemo(() => nodes.filter((n) => n.online), [nodes])
  const offlineNodes = useMemo(
    () => nodes.filter((n) => getNodeConnectionState(n) === 'offline'),
    [nodes],
  )
  const pendingNodes = useMemo(
    () => nodes.filter((n) => getNodeConnectionState(n) === 'pending'),
    [nodes],
  )
  const laggingNodes = useMemo(
    () => nodes.filter((n) => n.online && n.applied_rev < n.revision),
    [nodes],
  )
  const upgradableNodesCount = useMemo(
    () => nodes.filter((n) => n.upgrade_available).length,
    [nodes],
  )

  const totalRxBps = onlineNodes.reduce((s, n) => s + (n.status?.net_rx_bps ?? 0), 0)
  const totalTxBps = onlineNodes.reduce((s, n) => s + (n.status?.net_tx_bps ?? 0), 0)
  const totalConns = rawSessionCount(nodes)
  const { data: errorSummary } = useErrorLogsSummary()
  const unresolvedErrors = errorSummary?.unresolved_errors ?? 0

  const todayUp = overview?.today.up ?? 0
  const todayDown = overview?.today.down ?? 0

  const tightestQuota = useMemo(() => findTightestQuotaNode(nodes), [nodes])

  // 汇总全部 9 类待处理事项
  const { attentionItems, issueCount } = useMemo<{
    attentionItems: AttentionItem[]
    issueCount: number
  }>(() => {
    const items: AttentionItem[] = []
    let issues = 0
    const nowSec = Math.floor(Date.now() / 1000)

    if (unresolvedErrors > 0) {
      issues += 1
      items.push({
        key: 'unresolved-errors', tone: 'destructive',
        title: `${unresolvedErrors} 条运行错误未解决`,
        subtitle: '查看错误来源、最近发生时间和处理状态',
        actionLabel: '查看运行问题', to: '/logs', search: { tab: 'issues' },
      })
    }

    // 1. 节点离线
    for (const n of offlineNodes) {
      issues += 1
      items.push({
        key: `offline-${n.id}`,
        tone: 'destructive',
        title: `${n.name} 已离线`,
        subtitle: `最近心跳：${n.last_seen_at ? fmtTime(n.last_seen_at, 'relative') : '从未'}`,
        actionLabel: '查看服务器',
        to: '/nodes/$nodeId',
        params: { nodeId: String(n.id) },
      })
    }

    // 1b. 缺少 nftables（启用了 Snell 入站的在线服务器）
    for (const snItem of buildSnellNftAttentionItems(nodes)) {
      issues += 1
      items.push(snItem)
    }

    // 2. 配置未同步
    for (const n of laggingNodes) {
      issues += 1
      items.push({
        key: `lagging-${n.id}`,
        tone: 'warning',
        title: `${n.name} 配置未同步`,
        subtitle: `当前 rev ${n.applied_rev} / 目标 rev ${n.revision}`,
        actionLabel: '去同步',
        to: '/nodes/$nodeId',
        params: { nodeId: String(n.id) },
      })
    }

    // 3. 转发目标不通
    for (const f of forwards) {
      if (!f.enabled) continue
      const badHealth = f.health?.some((h) => !h.ok) ?? false
      if (f.status === 'error' || badHealth) {
        issues += 1
        items.push({
          key: `fwd-err-${f.id}`,
          tone: 'destructive',
          title: `转发「${f.name}」目标异常`,
          subtitle: f.error || `${f.node_name} :${f.port} 健康探测失败`,
          actionLabel: '排查',
          to: '/forwards/$forwardId',
          params: { forwardId: String(f.id) },
        })
      }
    }

    // 4. 节点额度 >= 80%
    for (const n of nodes) {
      const limit = n.quota?.quota_bytes ?? n.quota_bytes ?? 0
      if (!limit || limit <= 0) continue
      const used = n.quota?.used_bytes ?? 0
      const pct = (used / limit) * 100
      const exceeded = Boolean(n.quota?.exceeded ?? n.quota_exceeded) || pct >= 100
      if (pct >= 80 || exceeded) {
        issues += 1
        items.push({
          key: `node-quota-${n.id}`,
          tone: exceeded ? 'destructive' : 'warning',
          title: `${n.name} 流量额度${exceeded ? '已超限' : `已用 ${fmtPct(pct)}`}`,
          subtitle: `${fmtBytes(used)} / ${fmtBytes(limit)}`,
          actionLabel: '调整额度',
          to: '/nodes/$nodeId',
          params: { nodeId: String(n.id) },
        })
      }
    }

    // 5. 用户套餐 7 天内到期或流量 >= 90%
    for (const u of users) {
      if (!u.enabled) continue
      for (const p of u.plans) {
        if (p.status !== 'active' && p.status !== 'exhausted') continue
        const totalLimit = (p.quota_bytes || 0) + (p.extra_bytes || 0)
        const usagePct = totalLimit > 0 ? (p.used_bytes / totalLimit) * 100 : 0
        const remainDays =
          p.expires_at > 0 ? Math.ceil((p.expires_at - nowSec) / 86400) : null
        const quotaHigh = totalLimit > 0 && usagePct >= 90
        const expiringSoon = remainDays !== null && remainDays <= 7

        if (quotaHigh || expiringSoon) {
          issues += 1
          const reasons: string[] = []
          if (quotaHigh) reasons.push(`流量已用 ${fmtPct(Math.min(usagePct, 100))}`)
          if (expiringSoon) {
            reasons.push(remainDays! <= 0 ? '已到期' : `${remainDays} 天后到期`, localDay(new Date(p.expires_at * 1000)))
          }
          items.push({
            key: `user-plan-${u.id}-${p.id}`,
            tone: (remainDays !== null && remainDays <= 2) || usagePct >= 100 ? 'destructive' : 'warning',
            title: `用户「${u.name}」套餐预警`,
            subtitle: `${p.plan_name || '默认套餐'} · ${reasons.join(' · ')}`,
            actionLabel: '查看用户',
            to: '/users/$userId',
            params: { userId: String(u.id) },
          })
          break
        }
      }
    }

    // 6. 证书 14 天内到期
    for (const c of certs) {
      if (!c.not_after || c.not_after <= 0) continue
      const remainDays = Math.ceil((c.not_after - nowSec) / 86400)
      if (remainDays <= 14) {
        issues += 1
        items.push({
          key: `cert-exp-${c.id}`,
          tone: remainDays <= 3 ? 'destructive' : 'warning',
          title: `证书「${c.name}」${remainDays <= 0 ? '已过期' : `${remainDays} 天后到期`}`,
          subtitle: c.domains.slice(0, 2).join(', ') || '请及时续签证书',
          actionLabel: '管理证书',
          to: '/certificates/$certificateId',
          params: { certificateId: String(c.id) },
        })
      }
    }

    // 7. 主控有新版本（仅在有更新时出现，点开版本详情弹窗）
    if (sysUpdate?.has_update) {
      issues += 1
      items.push({
        key: 'master-update',
        tone: 'info',
        title: `主控发现新版本 v${sysUpdate.latest_version}`,
        subtitle: `当前版本 v${sysUpdate.current_version || 'dev'}`,
        actionLabel: '版本详情',
        onAction: () => setUpdateOpen(true),
      })
    }

    // 8. 节点可升级
    if (upgradableNodesCount > 0) {
      issues += 1
      items.push({
        key: 'nodes-upgrade',
        tone: 'info',
        title: `${upgradableNodesCount} 台服务器可升级 Agent`,
        subtitle: '前往服务器列表查看可用版本并批量升级',
        actionLabel: '前往升级',
        to: '/nodes',
      })
    }

    // 9. 等待接入（中性提示，不计入告警数）
    for (const n of pendingNodes) {
      items.push({
        key: `pending-${n.id}`,
        tone: 'muted',
        title: `${n.name} 等待接入`,
        subtitle: '尚未安装 Agent，完成后自动上线',
        actionLabel: '安装命令',
        to: '/nodes/$nodeId',
        params: { nodeId: String(n.id) },
      })
    }

    return { attentionItems: items, issueCount: issues }
  }, [
    unresolvedErrors,
    offlineNodes,
    laggingNodes,
    forwards,
    nodes,
    users,
    certs,
    sysUpdate,
    upgradableNodesCount,
    pendingNodes,
  ])

  const topUsers = useMemo(() => {
    const list = overview?.users ?? []
    return [...list]
      .sort((a, b) => b.today_up + b.today_down - (a.today_up + a.today_down))
      .slice(0, 6)
  }, [overview?.users])

  const maxUserToday = Math.max(...topUsers.map((u) => u.today_up + u.today_down), 1)

  const { chartData, chartUnit } = useMemo<{ chartData: SeriesPoint[]; chartUnit: string }>(() => {
    const pts = trafficQ.data?.points ?? []
    if (!pts.length) return { chartData: [], chartUnit: 'GiB' }
    const filled =
      trafficRange === '24h'
        ? fillTrafficSeries(pts, {
            granularity: 'hour',
            count: 24,
            formatLabel: (ts) => fmtTime(ts, 'hm'),
          })
        : fillTrafficSeries(pts, {
            granularity: 'day',
            count: trafficRange === '7d' ? 7 : 30,
            formatLabel: (ts) => fmtTime(ts, 'md'),
          })
    const maxBytes = Math.max(...filled.map((p) => p.up + p.down), 1)
    const { divisor, unit } = chooseByteUnit(maxBytes)
    const mapped = filled.map((p) => ({
      label: p.label,
      up: p.up / divisor,
      down: p.down / divisor,
    }))
    return { chartData: mapped, chartUnit: unit }
  }, [trafficQ.data?.points, trafficRange])

  // 第四行：协议用量占比（含上行、下行、节点数）
  const protocolShares = useMemo(() => {
    const items = subNodesQ.data?.items ?? []
    return aggregateProtocolShares(
      items.map((it) => ({
        protocol: it.protocol,
        totalBytes: it.up + it.down,
        up: it.up,
        down: it.down,
      })),
    )
  }, [subNodesQ.data?.items])

  // 第四行：线路质量汇总（按节点 + 节点较少时按节点×目标展开）
  const { probeSummaries, probeTargetRows } = useMemo(() => {
    const m = probeMatrixQ.data
    if (!m || m.cells.length === 0) return { probeSummaries: [], probeTargetRows: [] }
    const nodeNameById = new Map<number, string>()
    for (const n of m.nodes) nodeNameById.set(n.id, n.name)
    for (const n of nodes) {
      if (!nodeNameById.has(n.id)) nodeNameById.set(n.id, n.name)
    }
    const targetNameById = new Map<number, string>()
    for (const t of m.targets) targetNameById.set(t.id, t.name)

    const enriched = m.cells.map((c) => ({
      node_id: c.node_id,
      node_name: nodeNameById.get(c.node_id) || `服务器 #${c.node_id}`,
      target_id: c.target_id,
      target_name: targetNameById.get(c.target_id) || `目标 #${c.target_id}`,
      avg_ms: c.avg_ms,
      loss_pct: c.loss_pct,
      has_data: c.sent > 0,
    }))
    return {
      probeSummaries: summarizeProbeQualityByNode(enriched),
      probeTargetRows: summarizeProbeQualityByTarget(enriched),
    }
  }, [probeMatrixQ.data, nodes])

  // 第四行：即将到期与额度
  const expiryEntries = useMemo<ExpiryAndQuotaEntry[]>(() => {
    const list: ExpiryAndQuotaEntry[] = []
    const nowSec = Math.floor(Date.now() / 1000)

    for (const u of users) {
      if (!u.enabled) continue
      for (const p of u.plans) {
        if (p.status !== 'active' && p.status !== 'exhausted') continue
        const totalLimit = (p.quota_bytes || 0) + (p.extra_bytes || 0)
        const remainBytes = Math.max(0, totalLimit - p.used_bytes)
        const usagePct = totalLimit > 0 ? (p.used_bytes / totalLimit) * 100 : 0
        const remainDays =
          p.expires_at > 0 ? Math.ceil((p.expires_at - nowSec) / 86400) : null

        const needShow =
          (remainDays !== null && remainDays <= 30) || (totalLimit > 0 && usagePct >= 60)
        if (!needShow) continue

        const severity =
          (remainDays !== null && remainDays <= 3) || usagePct >= 95
            ? 'critical'
            : (remainDays !== null && remainDays <= 10) || usagePct >= 80
              ? 'warning'
              : 'info'
        const urgencyScore = Math.min(
          remainDays !== null ? remainDays : 999,
          totalLimit > 0 ? Math.max(0, 100 - usagePct) / 3 : 999,
        )
        const subParts: string[] = [p.plan_name || '套餐']
        if (totalLimit > 0) subParts.push(`剩余 ${fmtBytes(remainBytes)}`)
        if (remainDays !== null) {
          subParts.push(remainDays <= 0 ? '已到期' : `剩余 ${remainDays} 天`, localDay(new Date(p.expires_at * 1000)))
        }
        list.push({
          key: `exp-user-${u.id}-${p.id}`,
          kind: 'user_plan',
          title: u.name,
          subtitle: subParts.join(' · '),
          badgeText:
            remainDays !== null && remainDays <= 7
              ? remainDays <= 0
                ? '已到期'
                : `${remainDays} 天`
              : totalLimit > 0
                ? `${fmtPct(Math.min(100, usagePct))}`
                : `${remainDays ?? 0} 天`,
          severity,
          urgencyScore,
          to: '/users/$userId',
          params: { userId: String(u.id) },
        })
      }
    }

    for (const n of nodes) {
      const limit = n.quota?.quota_bytes ?? n.quota_bytes ?? 0
      if (!limit || limit <= 0) continue
      const used = n.quota?.used_bytes ?? 0
      const pct = Math.max(0, (used / limit) * 100)
      const exceeded = Boolean(n.quota?.exceeded ?? n.quota_exceeded) || pct >= 100
      const resetDay = n.quota_reset_day || 1
      const severity = exceeded ? 'critical' : pct >= 80 ? 'warning' : 'info'
      list.push({
        key: `exp-node-${n.id}`,
        kind: 'node_quota',
        title: `${n.name}（服务器额度）`,
        subtitle: `${fmtBytes(used)} / ${fmtBytes(limit)} · 每月 ${resetDay} 日重置`,
        badgeText: exceeded ? '已超限' : `已用 ${fmtPct(pct)}`,
        severity,
        urgencyScore: Math.max(0, 100 - pct) / 2,
        to: '/nodes/$nodeId',
        params: { nodeId: String(n.id) },
      })
    }

    for (const c of certs) {
      if (!c.not_after || c.not_after <= 0) continue
      const remainDays = Math.ceil((c.not_after - nowSec) / 86400)
      if (remainDays > 30) continue
      const severity = remainDays <= 3 ? 'critical' : remainDays <= 14 ? 'warning' : 'info'
      list.push({
        key: `exp-cert-${c.id}`,
        kind: 'cert',
        title: `证书：${c.name}`,
        subtitle: c.domains.slice(0, 2).join(', ') || 'TLS 证书',
        badgeText: remainDays <= 0 ? '已过期' : `${remainDays} 天`,
        severity,
        urgencyScore: remainDays,
        to: '/certificates/$certificateId',
        params: { certificateId: String(c.id) },
      })
    }

    return sortExpiryAndQuotaEntries(list)
  }, [users, nodes, certs])

  let body: ReactNode
  if (nodesQ.isLoading && !nodesQ.data) {
    body = (
      <div className="flex flex-col gap-5">
        <div className="flex items-end justify-between">
          <div>
            <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">网络概览</h1>
            <p className="mt-1 text-[13px] text-muted-foreground">正在加载服务器与流量数据…</p>
          </div>
        </div>
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 md:gap-4 2xl:grid-cols-6">
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <div key={i} className="rounded-[10px] border border-border bg-card p-5">
              <Skeleton className="h-3 w-20" />
              <Skeleton className="mt-2.5 h-7 w-28" />
              <Skeleton className="mt-2 h-3 w-36" />
            </div>
          ))}
        </div>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-[2fr_1fr]">
          <Card>
            <CardContent>
              <Skeleton className="h-[340px] w-full" />
            </CardContent>
          </Card>
          <div className="flex flex-col gap-4">
            <Card>
              <CardContent>
                <Skeleton className="h-[150px] w-full" />
              </CardContent>
            </Card>
            <Card>
              <CardContent>
                <Skeleton className="h-[150px] w-full" />
              </CardContent>
            </Card>
          </div>
        </div>
        <SlowLoadHint
          loading={nodesQ.isLoading && !nodesQ.data}
          onRetry={() => {
            void nodesQ.refetch()
            void overviewQ.refetch()
          }}
        />
      </div>
    )
  } else if (nodesQ.isError && !nodesQ.data) {
    body = (
      <div className="flex flex-col gap-5">
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">网络概览</h1>
        <ErrorState
          title="无法获取服务器数据"
          message={nodesQ.error instanceof Error ? nodesQ.error.message : '请检查主控服务状态'}
          onRetry={() => {
            void nodesQ.refetch()
            void overviewQ.refetch()
          }}
        />
      </div>
    )
  } else if (nodes.length === 0) {
    body = (
      <div className="flex flex-col gap-5">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">网络概览</h1>
            <p className="mt-1 text-[13px] text-muted-foreground">
              实时吞吐、服务器与订阅节点用量及待处理事项
            </p>
          </div>
        </div>
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Server />}
              title="还没有接入任何服务器"
              description="先创建第一台服务器并部署 Agent，仪表盘将自动汇总心跳、流量与在线连接。"
              action={
                <Button variant="default" onClick={() => setCreateOpen(true)}>
                  <Plus />
                  新建第一台服务器
                </Button>
              }
            />
          </CardContent>
        </Card>
      </div>
    )
  } else {
    body = (
      <div className="flex flex-col gap-5" data-overview-page="v2">
        {/* 顶栏 */}
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">网络概览</h1>
            <p className="mt-1 text-[13px] text-muted-foreground">
              {nodes.length} 台服务器 · {onlineNodes.length} 台在线 · <span title={RAW_SESSION_HINT}>{totalConns} 条原始会话</span>
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline" onClick={() => void navigate({ to: '/nodes' })}>
              全部服务器
            </Button>
            <Button variant="default" onClick={() => setCreateOpen(true)}>
              <Plus />
              新建服务器
            </Button>
          </div>
        </div>

        {/* 第一行：6 个 KPI 卡 */}
        <DashboardKpiRow
          totalNodes={nodes.length}
          onlineCount={onlineNodes.length}
          offlineCount={offlineNodes.length}
          pendingCount={pendingNodes.length}
          totalRxBps={totalRxBps}
          totalTxBps={totalTxBps}
          totalConns={totalConns}
          overview={overview}
          overviewLoading={overviewQ.isLoading && !overviewQ.data}
          tightestQuota={tightestQuota}
        />

        {/* 第二行：左 2/3 全网流量 + 右 1/3 待处理事项与用户用量 Top */}
        <div
          className="grid grid-cols-1 items-stretch gap-4 lg:grid-cols-[2fr_1fr]"
          data-overview-row="2"
          data-overview-row-cards="traffic-attention"
        >
          <Card className="flex h-full flex-col" data-card="network-traffic">
            <CardHeader className="flex-wrap gap-3">
              <div>
                <CardTitle>全网流量</CardTitle>
                <CardDescription>
                  {trafficRange === '24h'
                    ? '按小时汇总上行与下行字节，悬停查看精确数值'
                    : `近 ${trafficRange === '7d' ? '7' : '30'} 天按日汇总上行与下行字节`}
                </CardDescription>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <div className="flex items-center gap-3 text-[12px] text-muted-foreground">
                  <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                    <span className="inline-block size-2.5 rounded-[3px] bg-chart-down" />
                    下行
                  </span>
                  <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                    <span className="inline-block size-2.5 rounded-[3px] bg-chart-up" />
                    上行
                  </span>
                </div>
                <SegmentedControl
                  value={trafficRange}
                  onChange={(v) => setTrafficRange(v as TrafficRangeKey)}
                  items={TRAFFIC_RANGE_OPTIONS}
                />
              </div>
            </CardHeader>
            <CardContent className="flex flex-1 flex-col">
              <div className="min-h-[260px] flex-1">
                {trafficQ.isLoading && !trafficQ.data ? (
                  <Skeleton className="h-full min-h-[260px] w-full" />
                ) : trafficQ.isError && !trafficQ.data ? (
                  <div className="flex h-full min-h-[260px] flex-col items-center justify-center gap-2 text-[12.5px] text-muted-foreground">
                    <AlertCircle className="size-5 text-destructive" />
                    <span>流量曲线加载失败</span>
                    <Button variant="outline" size="xs" onClick={() => void trafficQ.refetch()}>
                      <RefreshCw className="size-3" />
                      重试
                    </Button>
                  </div>
                ) : (
                  <AreaChart
                    data={chartData}
                    unit={chartUnit}
                    fillHeight
                    emptyText={
                      trafficRange === '24h' ? '近 24 小时暂无流量上报' : '所选时间段暂无流量上报'
                    }
                  />
                )}
              </div>

              {forwards.length > 0 && (() => {
                const fwdToday = forwards.reduce((s, f) => s + f.today_up + f.today_down, 0)
                const proxyToday = todayUp + todayDown
                const totalToday = proxyToday + fwdToday
                const proxyPct = totalToday > 0 ? (proxyToday / totalToday) * 100 : 0
                const fwdPct = totalToday > 0 ? (fwdToday / totalToday) * 100 : 0
                return (
                  <div className="mt-4 border-t border-border pt-3">
                    <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2 text-[12px]">
                      <span className="font-medium text-foreground-secondary">
                        今日流量构成（代理 vs 转发）
                      </span>
                      <Link to="/forwards" className="text-primary-ink hover:underline">
                        端口转发（{forwards.length}）→
                      </Link>
                    </div>
                    <div className="flex h-2 gap-0.5 overflow-hidden rounded-full bg-muted">
                      {totalToday > 0 ? (
                        <>
                          <div
                            className="bg-chart-up transition-all"
                            style={{ width: `${proxyPct.toFixed(1)}%` }}
                          />
                          <div
                            className="bg-chart-down transition-all"
                            style={{ width: `${fwdPct.toFixed(1)}%` }}
                          />
                        </>
                      ) : (
                        <div className="w-full bg-border-strong/50" />
                      )}
                    </div>
                    <div className="tabular-mono mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                      <span>
                        代理入站 {fmtBytes(proxyToday)}
                        {totalToday > 0 ? `（${fmtPct(proxyPct)}）` : ''}
                      </span>
                      <span>
                        端口转发 {fmtBytes(fwdToday)}
                        {totalToday > 0 ? `（${fmtPct(fwdPct)}）` : ''}
                      </span>
                    </div>
                  </div>
                )
              })()}
            </CardContent>
          </Card>

          <DashboardAttentionAndUsers
            attentionItems={attentionItems}
            issueCount={issueCount}
            topUsers={topUsers}
            maxUserToday={maxUserToday}
            usersLoading={overviewQ.isLoading && !overviewQ.data}
            usersError={overviewQ.isError && !overviewQ.data}
            onRetryUsers={() => void overviewQ.refetch()}
          />
        </div>

        {/* 第三行：服务器用量 + 订阅节点用量 */}
        <DashboardUsageRankRow
          range={usageRange}
          onRangeChange={setUsageRange}
          nodes={nodes}
          servers={serversQ.data?.servers ?? []}
          serversLoading={serversQ.isLoading && !serversQ.data}
          serversError={serversQ.isError && !serversQ.data}
          onRetryServers={() => void serversQ.refetch()}
          subNodes={subNodesQ.data?.items ?? []}
          subNodesLoading={subNodesQ.isLoading && !subNodesQ.data}
          subNodesError={subNodesQ.isError && !subNodesQ.data}
          onRetrySubNodes={() => void subNodesQ.refetch()}
        />

        {/* 第四行：协议用量占比 + 线路质量 + 即将到期与额度（空卡自动隐藏） */}
        <DashboardInsightsRow
          protocolShares={protocolShares}
          subNodes={subNodesQ.data?.items ?? []}
          protocolLoading={subNodesQ.isLoading && !subNodesQ.data}
          probeSummaries={probeSummaries}
          probeTargetRows={probeTargetRows}
          probeTargetCount={probeMatrixQ.data?.targets.length ?? 0}
          probeLoading={probeMatrixQ.isLoading && !probeMatrixQ.data}
          probeError={probeMatrixQ.isError && !probeMatrixQ.data}
          onRetryProbe={() => void probeMatrixQ.refetch()}
          expiryEntries={expiryEntries}
          expiryLoading={
            (usersQ.isLoading && !usersQ.data) || (certsQ.isLoading && !certsQ.data)
          }
        />
      </div>
    )
  }

  return (
    <>
      {body}
      <CreateNodeDialog open={createOpen} onOpenChange={setCreateOpen} />
      <UpdateNoticeDialog open={updateOpen} onOpenChange={setUpdateOpen} status={sysUpdate} />
    </>
  )
}
