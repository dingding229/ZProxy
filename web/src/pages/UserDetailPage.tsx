import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  Copy,
  Eye,
  EyeOff,
  Inbox,
  KeyRound,
  Pencil,
  Power,
  RefreshCw,
  Server,
  Trash2,
  Unplug,
  Users,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  useDeleteUser,
  useResetUserCredentials,
  useResetUserSubToken,
  useUpdateUser,
  useUser,
  useUsers,
} from '@/api/users'
import { EMPTY_CONN_DEST_HINT, useAllConns, useKillConn } from '@/api/conns'
import { useAllInbounds } from '@/api/inbounds'
import { useNodes } from '@/api/nodes'
import { usePlans, useUserPlans } from '@/api/plans'
import { useStatsTraffic, useStatsTrafficGrouped } from '@/api/stats'
import { ApiError } from '@/api/http'
import type { AggregatedConn, Inbound } from '@/api/types'
import { fmtBytes, fmtDuration, fmtTime, maskSecret } from '@/lib/format'
import { getInboundDisplayName, isPortRangeInbound } from '@/lib/protocols'
import { getInboundPortRange } from '@/lib/relays'
import { Button } from '@/components/ui/button'
import { Badge, ProtocolBadge, StatusDot } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { EllipsisCell, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { SegmentedControl } from '@/components/ui/tabs'
import { AreaChart, type SeriesPoint } from '@/components/charts/AreaChart'
import { BarChart } from '@/components/charts/BarChart'
import { chooseByteUnit } from '@/components/charts/nice-ticks'
import { IpWithGeo } from '@/components/IpWithGeo'
import { UserPlansCard } from '@/components/users/UserPlansCard'
import { UserSubscriptionCard } from '@/components/users/UserSubscriptionCard'
import { UserPortalConfigCard } from '@/components/users/UserPortalConfigCard'
import { UserAccessLogTab } from '@/components/users/UserAccessLogTab'
import { UserOnlineIPsCard } from '@/components/users/UserOnlineIPsCard'
import { UserAccessRulesCard } from '@/components/users/UserAccessRulesCard'
import { UserFormDialog } from './UserFormDialog'

type TrafficRange = '24h' | '30d'
type TrafficChartMode = 'total' | 'inbound' | 'node'

function CredentialField({ label, value }: { label: string; value: string }) {
  const [shown, setShown] = useState(false)
  const [copied, setCopied] = useState(false)
  const timerRef = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current)
      }
    }
  }, [])

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      toast.success(`已复制${label}`)
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current)
      }
      timerRef.current = window.setTimeout(() => {
        setCopied(false)
        timerRef.current = null
      }, 1800)
    } catch {
      toast.error('复制失败，请手动选中复制')
    }
  }

  return (
    <div className="flex min-h-[54px] items-center justify-between gap-3 rounded-[6px] border border-border bg-muted px-3 py-2">
      <div className="min-w-0 flex-1">
        <div className="text-[11px] leading-4 text-muted-foreground">{label}</div>
        <div
          className="tabular-mono mt-0.5 truncate text-[12px] leading-5 text-foreground"
          title={shown ? value : '点击右侧按钮查看全文'}
        >
          {shown ? value : maskSecret(value)}
        </div>
      </div>
      <div className="flex shrink-0 items-center gap-1">
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          className="size-7"
          onClick={() => setShown((v) => !v)}
          aria-label={shown ? `隐藏${label}` : `显示${label}`}
          title={shown ? '隐藏' : '显示'}
        >
          {shown ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          className="size-7"
          onClick={() => void handleCopy()}
          aria-label={`复制${label}`}
          title={copied ? '已复制' : `复制${label}`}
        >
          {copied ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
        </Button>
      </div>
    </div>
  )
}

export function UserDetailPage({ userId }: { userId: number }) {
  const navigate = useNavigate()
  const [detailTab, setDetailTab] = useState<'overview' | 'access'>('overview')
  const [range, setRange] = useState<TrafficRange>('24h')
  const [chartMode, setChartMode] = useState<TrafficChartMode>('inbound')
  const [editOpen, setEditOpen] = useState(false)
  const [resetCredOpen, setResetCredOpen] = useState(false)
  const [resetSubOpen, setResetSubOpen] = useState(false)
  const [deleteOpen, setDeleteOpen] = useState(false)
  const [killingConn, setKillingConn] = useState<AggregatedConn | null>(null)

  const userQ = useUser(userId)
  const hasUser = Boolean(userQ.data)
  const usersListQ = useUsers()
  const nodesQ = useNodes()
  const allInboundsQ = useAllInbounds({}, { enabled: hasUser })
  const userPlansQ = useUserPlans(userId, { enabled: hasUser })
  const plansQ = usePlans()
  const connsQ = useAllConns({ user_id: userId }, { enabled: hasUser })

  const updateMut = useUpdateUser(userId)
  const resetCredMut = useResetUserCredentials(userId)
  const resetSubMut = useResetUserSubToken(userId)
  const deleteMut = useDeleteUser()
  const killConnMut = useKillConn()

  const [nowMin, setNowMin] = useState(() => Math.floor(Date.now() / 60_000) * 60)

  useEffect(() => {
    const id = window.setInterval(() => {
      setNowMin(Math.floor(Date.now() / 60_000) * 60)
    }, 60_000)
    return () => window.clearInterval(id)
  }, [])
  const timeWindow = useMemo(() => {
    if (range === '24h') {
      return { granularity: 'hour' as const, from: nowMin - 24 * 3600, to: nowMin }
    }
    return { granularity: 'day' as const, from: nowMin - 30 * 86400, to: nowMin }
  }, [range, nowMin])

  const totalTrafficQ = useStatsTraffic(
    { user_id: userId, ...timeWindow },
    { enabled: hasUser && chartMode === 'total' },
  )
  const groupedTrafficQ = useStatsTrafficGrouped(
    {
      user_id: userId,
      group_by: chartMode === 'node' ? 'node' : 'inbound',
      ...timeWindow,
    },
    { enabled: hasUser && chartMode !== 'total' },
  )

  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const nodeNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const n of nodes) m.set(n.id, n.name)
    return m
  }, [nodes])

  const userPlans = useMemo(() => userPlansQ.data ?? [], [userPlansQ.data])
  const hasPlans = userPlans.length > 0

  const assignedInbounds = useMemo(() => {
    const all = allInboundsQ.data?.inbounds ?? []
    const result: Array<{
      nodeId: number
      nodeName: string
      inbound: Inbound
      planNames: string[]
    }> = []

    if (hasPlans) {
      const planMap = new Map((plansQ.data ?? []).map((p) => [p.id, p]))
      const inboundToPlans = new Map<number, string[]>()
      for (const up of userPlans) {
        if (up.status !== 'active') continue
        const tpl = planMap.get(up.plan_id)
        const label = up.plan_name || tpl?.name || `套餐 #${up.plan_id}`
        for (const ibId of tpl?.inbound_ids ?? []) {
          const list = inboundToPlans.get(ibId) ?? []
          if (!list.includes(label)) list.push(label)
          inboundToPlans.set(ibId, list)
        }
      }
      for (const ib of all) {
        const planNames = inboundToPlans.get(ib.id)
        if (planNames && planNames.length > 0) {
          result.push({
            nodeId: ib.node_id,
            nodeName: nodeNameMap.get(ib.node_id) ?? `节点 #${ib.node_id}`,
            inbound: ib,
            planNames,
          })
        }
      }
      return result
    }

    for (const ib of all) {
      if (ib.all_users || ib.user_ids.includes(userId)) {
        result.push({
          nodeId: ib.node_id,
          nodeName: nodeNameMap.get(ib.node_id) ?? `节点 #${ib.node_id}`,
          inbound: ib,
          planNames: [],
        })
      }
    }
    return result
  }, [allInboundsQ.data?.inbounds, hasPlans, nodeNameMap, plansQ.data, userId, userPlans])

  const totalChart = useMemo<{ data: SeriesPoint[]; unit: string }>(() => {
    const pts = totalTrafficQ.data?.points ?? []
    if (!pts.length) return { data: [], unit: 'GiB' }
    const maxBytes = Math.max(...pts.map((p) => p.up + p.down), 1)
    const { divisor, unit } = chooseByteUnit(maxBytes)
    return {
      unit,
      data: pts.map((p) => ({
        label: range === '24h' ? fmtTime(p.time, 'hm') : fmtTime(p.time, 'md'),
        up: p.up / divisor,
        down: p.down / divisor,
      })),
    }
  }, [totalTrafficQ.data?.points, range])

  const groupedChart = useMemo<{ data: SeriesPoint[]; unit: string }>(() => {
    const series = groupedTrafficQ.data?.series ?? []
    if (!series.length) return { data: [], unit: 'GiB' }
    const sums = series.map((s) => {
      let up = 0
      let down = 0
      for (const pt of s.points) {
        up += pt.up
        down += pt.down
      }
      return { label: s.label, up, down }
    })
    const maxBytes = Math.max(...sums.map((s) => s.up + s.down), 1)
    const { divisor, unit } = chooseByteUnit(maxBytes)
    return {
      unit,
      data: sums.map((s) => ({
        label: s.label,
        up: s.up / divisor,
        down: s.down / divisor,
      })),
    }
  }, [groupedTrafficQ.data?.series])

  const listSummary = useMemo(
    () => (usersListQ.data?.users ?? []).find((u) => u.id === userId),
    [usersListQ.data?.users, userId],
  )

  if (userQ.isLoading) {
    return (
      <div className="flex flex-col gap-5">
        <Skeleton className="h-4 w-24" />
        <Skeleton className="h-8 w-52" />
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Card><CardContent><Skeleton className="h-[240px] w-full" /></CardContent></Card>
          <Card><CardContent><Skeleton className="h-[240px] w-full" /></CardContent></Card>
        </div>
      </div>
    )
  }

  if (userQ.isError || !userQ.data) {
    const isNotFound =
      (userQ.error instanceof ApiError && userQ.error.status === 404) ||
      (!userQ.isError && !userQ.data)
    return (
      <div className="flex flex-col gap-4">
        <Link
          to="/users"
          className="inline-flex w-fit items-center gap-1.5 text-[13px] text-muted-foreground hover:text-foreground"
        >
          <ArrowLeft className="size-4" />
          返回用户列表
        </Link>
        {isNotFound ? (
          <Card>
            <CardContent className="p-0">
              <EmptyState
                icon={<Users />}
                title="用户不存在"
                description="该用户可能已被删除，或访问的链接无效。"
                action={
                  <Button variant="outline" onClick={() => void navigate({ to: '/users' })}>
                    返回列表
                  </Button>
                }
              />
            </CardContent>
          </Card>
        ) : (
          <ErrorState
            title="加载用户详情失败"
            message={userQ.error instanceof Error ? userQ.error.message : '请稍后重试'}
            onRetry={() => void userQ.refetch()}
          />
        )}
      </div>
    )
  }

  const user = userQ.data
  const conns = connsQ.data?.conns ?? []
  const partialNodes = connsQ.data?.partial_nodes ?? []
  const nowSec = Math.floor(Date.now() / 1000)

  const handleToggleEnabled = async () => {
    try {
      await updateMut.mutateAsync({ enabled: !user.enabled })
      toast.success(user.enabled ? `已暂停用户「${user.name}」` : `已启用用户「${user.name}」`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '更新状态失败')
    }
  }

  const handleResetCreds = async () => {
    try {
      await resetCredMut.mutateAsync()
      toast.success('已重置全部协议凭据并热下发至关联节点')
      setResetCredOpen(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '重置凭据失败')
    }
  }

  const handleResetSubToken = async () => {
    try {
      await resetSubMut.mutateAsync()
      toast.success('已重置订阅令牌，旧令牌立即失效')
      setResetSubOpen(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '重置订阅令牌失败')
    }
  }

  const handleDelete = async () => {
    try {
      await deleteMut.mutateAsync(user.id)
      toast.success(`已删除用户「${user.name}」`)
      setDeleteOpen(false)
      void navigate({ to: '/users', replace: true })
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '删除用户失败')
    }
  }

  const handleConfirmKillConn = async () => {
    if (!killingConn) return
    try {
      await killConnMut.mutateAsync({
        nodeId: killingConn.node_id,
        req: { ids: [killingConn.id] },
      })
      toast.success('已下发断开连接指令')
      setKillingConn(null)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '断开连接失败')
    }
  }

  const trafficLoading = chartMode === 'total' ? totalTrafficQ.isLoading : groupedTrafficQ.isLoading
  const trafficError = chartMode === 'total' ? totalTrafficQ.isError : groupedTrafficQ.isError
  const trafficErrObj = chartMode === 'total' ? totalTrafficQ.error : groupedTrafficQ.error

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-col gap-2">
        <Link
          to="/users"
          className="inline-flex w-fit items-center gap-1.5 text-[13px] text-muted-foreground hover:text-foreground"
        >
          <ArrowLeft className="size-4" />
          返回用户列表
        </Link>

        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">{user.name}</h1>
              {user.enabled ? (
                <Badge variant="success">启用</Badge>
              ) : (
                <Badge variant="default">已暂停</Badge>
              )}
              {user.online ? (
                <Badge variant="teal" className="tabular-mono">
                  <StatusDot variant="success" />
                  在线 · {user.online_conns} 连接
                </Badge>
              ) : (
                <Badge variant="default">离线</Badge>
              )}
            </div>
            <p className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[13px] text-muted-foreground">
              {user.note && (
                <>
                  <span>{user.note}</span>
                  <span>·</span>
                </>
              )}
              <span
                className="tabular-mono"
                title={user.last_active_at > 0 ? fmtTime(user.last_active_at, 'full') : undefined}
              >
                最近活跃 {user.last_active_at > 0 ? fmtTime(user.last_active_at, 'relative') : '从未'}
              </span>
              {listSummary && (
                <>
                  <span>·</span>
                  <span className="tabular-mono">
                    今日 {fmtBytes(listSummary.today_up + listSummary.today_down)}
                  </span>
                  <span>·</span>
                  <span className="tabular-mono">
                    本月 {fmtBytes(listSummary.month_up + listSummary.month_down)}
                  </span>
                </>
              )}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" size="sm" onClick={() => setEditOpen(true)}>
              <Pencil />
              编辑
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void handleToggleEnabled()}
              disabled={updateMut.isPending}
            >
              <Power />
              {user.enabled ? '暂停用户' : '启用用户'}
            </Button>
            <Button variant="destructive-outline" size="sm" onClick={() => setDeleteOpen(true)}>
              <Trash2 />
              删除
            </Button>
          </div>
        </div>
      </div>

      {/* 页签切换：概览 / 访问记录 */}
      <div
        role="tablist"
        aria-label="用户详情页签"
        className="inline-flex w-fit items-center gap-1 rounded-[8px] border border-border bg-muted p-1"
      >
        {(
          [
            { key: 'overview', label: '概览' },
            { key: 'access', label: '访问记录' },
          ] as const
        ).map((t) => {
          const active = detailTab === t.key
          return (
            <button
              key={t.key}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setDetailTab(t.key)}
              className={`rounded-[6px] px-3 py-1.5 text-[13px] transition-colors cursor-pointer ${
                active
                  ? 'bg-card font-semibold text-foreground shadow-xs'
                  : 'font-medium text-muted-foreground hover:text-foreground'
              }`}
            >
              {t.label}
            </button>
          )
        })}
      </div>

      {detailTab === 'access' ? (
        <UserAccessLogTab
          userId={user.id}
          assignedInbounds={assignedInbounds}
          nodes={nodes}
        />
      ) : (
        <>
      {/* 在线节点分布（存在活跃节点时展示） */}
      {user.online_nodes.length > 0 && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>在线节点分布（{user.online_nodes.length}）</CardTitle>
              <CardDescription>来自各在线节点的实时活跃会话上报</CardDescription>
            </div>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2.5">
            {user.online_nodes.map((on) => {
              const name = nodeNameMap.get(on.node_id) ?? `节点 #${on.node_id}`
              return (
                <Link
                  key={on.node_id}
                  to="/nodes/$nodeId"
                  params={{ nodeId: String(on.node_id) }}
                  className="flex flex-wrap items-center gap-2 rounded-[8px] border border-border bg-muted/40 px-3 py-2 text-[12px] transition-colors hover:bg-accent"
                >
                  <Server className="size-3.5 text-primary" />
                  <span className="font-semibold text-foreground">{name}</span>
                  <Badge variant="teal" className="tabular-mono">
                    {on.conns} 连接
                  </Badge>
                  {on.ips.length > 0 && (
                    <span className="inline-flex flex-wrap items-center gap-1.5 text-muted-foreground">
                      {on.ips.map((ip) => (
                        <IpWithGeo key={ip} ip={ip} />
                      ))}
                    </span>
                  )}
                </Link>
              )
            })}
          </CardContent>
        </Card>
      )}

      {/* 在线 IP / 设备数限制（V9B） */}
      <UserOnlineIPsCard user={user} />

      {/* 生效中的访问控制规则（V9C） */}
      <UserAccessRulesCard userId={user.id} />

      {/* 用户套餐实例 */}
      <UserPlansCard userId={user.id} />

      {/* 订阅分发与预览 */}
      <UserSubscriptionCard
        user={user}
        onRequestResetToken={() => setResetSubOpen(true)}
      />

      {/* 用户门户登录配置（V9G） */}
      <UserPortalConfigCard user={user} />

      {/* 各协议凭据 */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>各协议凭据</CardTitle>
            <CardDescription>默认保留首尾 4 位方便核对，点击展开全文或直接复制</CardDescription>
          </div>
          <Button variant="destructive-outline" size="xs" onClick={() => setResetCredOpen(true)}>
            <KeyRound />
            重置凭据
          </Button>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-2 md:grid-cols-2">
          <CredentialField label="VLESS UUID" value={user.uuid} />
          <CredentialField label="SS2022 用户密钥" value={user.ss_key} />
          <CredentialField label="AnyTLS 密码" value={user.anytls_pass} />
          <CredentialField label="Socks5 凭据 (user:pass)" value={`${user.socks_user}:${user.socks_pass}`} />
          <CredentialField label="Snell PSK" value={user.snell_psk} />
          <CredentialField label="ShadowTLS v3 密码" value={user.shadowtls_pass} />
        </CardContent>
      </Card>

      {/* 流量分布 + 所属入站 */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>流量分布</CardTitle>
              <CardDescription>
                {range === '24h' ? '过去 24 小时' : '过去 30 天'}
                {chartMode === 'inbound'
                  ? ' · 按入站堆叠'
                  : chartMode === 'node'
                    ? ' · 按节点堆叠'
                    : ' · 总趋势'}
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <SegmentedControl
                value={chartMode}
                onChange={setChartMode}
                items={[
                  { value: 'inbound', label: '按入站' },
                  { value: 'node', label: '按节点' },
                  { value: 'total', label: '趋势' },
                ]}
              />
              <SegmentedControl
                value={range}
                onChange={setRange}
                items={[
                  { value: '24h', label: '24 小时' },
                  { value: '30d', label: '30 天' },
                ]}
              />
            </div>
          </CardHeader>
          <CardContent>
            {trafficLoading ? (
              <Skeleton className="h-[224px] w-full" />
            ) : trafficError ? (
              <ErrorState
                title="加载流量数据失败"
                message={trafficErrObj instanceof Error ? trafficErrObj.message : '请稍后重试'}
                onRetry={() => {
                  if (chartMode === 'total') void totalTrafficQ.refetch()
                  else void groupedTrafficQ.refetch()
                }}
              />
            ) : chartMode === 'total' ? (
              <AreaChart
                data={totalChart.data}
                unit={totalChart.unit}
                height={224}
                emptyText={range === '24h' ? '过去 24 小时暂无流量记录' : '过去 30 天暂无流量记录'}
              />
            ) : (
              <BarChart
                data={groupedChart.data}
                stacked
                unit={groupedChart.unit}
                height={224}
                emptyText={range === '24h' ? '过去 24 小时暂无分组流量记录' : '过去 30 天暂无分组流量记录'}
              />
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div>
              <CardTitle>所属入站（{assignedInbounds.length}）</CardTitle>
              <CardDescription>
                {hasPlans
                  ? '该用户已分配套餐，可访问入站由生效中套餐的入站列表决定'
                  : '通过跨节点入站列表实时汇总该用户可访问的入站'}
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            {allInboundsQ.isLoading || userPlansQ.isLoading ? (
              <div className="flex flex-col gap-2.5">
                {[0, 1, 2].map((i) => (
                  <Skeleton key={i} className="h-11 w-full" />
                ))}
              </div>
            ) : allInboundsQ.isError ? (
              <ErrorState
                title="加载入站列表失败"
                message={allInboundsQ.error instanceof Error ? allInboundsQ.error.message : '请稍后重试'}
                onRetry={() => void allInboundsQ.refetch()}
              />
            ) : assignedInbounds.length === 0 ? (
              <EmptyState
                className="py-8"
                icon={<Inbox />}
                title={hasPlans ? '暂无生效套餐可用入站' : '暂未关联任何入站'}
                description={
                  hasPlans
                    ? '当前没有处于生效状态的套餐包含可用入站（套餐可能已暂停、到期或超额）。'
                    : '在入站配置中勾选该用户（或设为全部用户）后，凭据会自动下发。'
                }
              />
            ) : (
              <div className="flex flex-col gap-2">
                {assignedInbounds.map(({ nodeId, nodeName, inbound, planNames }) => {
                  const assignedPort = inbound.user_ports?.find((up) => up.user_id === userId)
                  const portRange = isPortRangeInbound(inbound.protocol, inbound.settings)
                  const range = getInboundPortRange(inbound)
                  const portText = assignedPort
                    ? `:${assignedPort.port}（独占）`
                    : portRange
                      ? '每用户端口'
                      : `:${inbound.port}`
                  const relayMappings = (inbound.relays ?? [])
                    .map((rf) => {
                      if (range) {
                        if (!assignedPort) return null
                        const mapped = rf.port + (assignedPort.port - range.start)
                        if (mapped < 1 || mapped > 65535) return null
                        return { id: rf.forward_id, nodeName: rf.node_name, port: mapped }
                      }
                      return { id: rf.forward_id, nodeName: rf.node_name, port: rf.port }
                    })
                    .filter((x): x is { id: number; nodeName: string; port: number } => x !== null)
                  return (
                    <Link
                      key={`${nodeId}-${inbound.id}`}
                      to="/inbounds/$inboundId"
                      params={{ inboundId: String(inbound.id) }}
                      className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/40 px-3 py-2.5 transition-colors hover:bg-accent"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-2">
                          <span
                            className="truncate text-[13px] font-semibold text-foreground"
                            title={`${getInboundDisplayName(inbound)}（${inbound.tag}）`}
                          >
                            {getInboundDisplayName(inbound)}
                          </span>
                          {inbound.name && inbound.name.trim() !== inbound.tag && (
                            <span className="tabular-mono hidden text-[11px] text-muted-foreground sm:inline">
                              {inbound.tag}
                            </span>
                          )}
                          <ProtocolBadge protocol={inbound.protocol} />
                          {!inbound.enabled && <Badge variant="default">已停用</Badge>}
                        </div>
                        <div className="flex items-center gap-2 text-[12px] text-muted-foreground">
                          <span className="whitespace-nowrap">{nodeName}</span>
                          <span className="tabular-mono whitespace-nowrap">{portText}</span>
                          {planNames.length > 0 ? (
                            <Badge
                              variant="teal"
                              title={`授权套餐：${planNames.join('、')}`}
                            >
                              套餐 · {planNames[0]}
                              {planNames.length > 1 ? ` +${planNames.length - 1}` : ''}
                            </Badge>
                          ) : (
                            <Badge variant={inbound.all_users ? 'teal' : 'default'}>
                              {inbound.all_users ? '全部用户' : '指定用户'}
                            </Badge>
                          )}
                        </div>
                      </div>
                      {relayMappings.length > 0 && (
                        <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                          <span>转发端口：</span>
                          {relayMappings.map((rm) => (
                            <span
                              key={rm.id}
                              className="tabular-mono rounded border border-border bg-card px-1.5 py-0.5 text-foreground-secondary"
                            >
                              {rm.nodeName} :{rm.port}
                            </span>
                          ))}
                        </div>
                      )}
                    </Link>
                  )
                })}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* 当前在线连接 */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>当前在线连接（{conns.length}）</CardTitle>
            <CardDescription>汇总所有在线节点上属于该用户的实时代理会话，每 5 秒自动刷新</CardDescription>
          </div>
          <Button
            variant="outline"
            size="xs"
            onClick={() => void connsQ.refetch()}
            disabled={connsQ.isFetching}
          >
            <RefreshCw className={connsQ.isFetching ? 'animate-spin' : ''} />
            刷新
          </Button>
        </CardHeader>

        {partialNodes.length > 0 && (
          <div className="flex items-center gap-2 border-b border-warning-border bg-warning-soft px-4 py-2.5 text-[12px] text-warning md:px-5">
            <AlertTriangle className="size-4 shrink-0" />
            <span>
              部分节点未响应（
              {partialNodes.map((nid) => nodeNameMap.get(nid) ?? `#${nid}`).join('、')}
              ），连接列表可能不完整
            </span>
          </div>
        )}

        {connsQ.isLoading ? (
          <CardContent className="flex flex-col gap-2.5">
            {[0, 1, 2].map((i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </CardContent>
        ) : connsQ.isError ? (
          <CardContent>
            <ErrorState
              title="加载在线连接失败"
              message={connsQ.error instanceof Error ? connsQ.error.message : '请稍后重试'}
              onRetry={() => void connsQ.refetch()}
            />
          </CardContent>
        ) : conns.length === 0 ? (
          <CardContent className="py-8 text-center text-[13px] text-muted-foreground">
            当前无活跃连接
          </CardContent>
        ) : (
          <>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>节点 / 入站</TableHead>
                    <TableHead>传输</TableHead>
                    <TableHead>来源地址</TableHead>
                    <TableHead>目标地址</TableHead>
                    <TableHead className="text-right">已传输流量</TableHead>
                    <TableHead className="text-right">持续时长</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {conns.map((c) => {
                    const dur = c.start > 0 ? Math.max(0, nowSec - c.start) : 0
                    return (
                      <TableRow key={`${c.node_id}-${c.id}`}>
                        <TableCell className="whitespace-nowrap">
                          <div className="font-medium text-foreground">
                            {nodeNameMap.get(c.node_id) ?? `节点 #${c.node_id}`}
                          </div>
                          <div className="tabular-mono text-[11px] text-muted-foreground">
                            {c.inbound_tag}
                          </div>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <Badge variant="default" className="tabular-mono">
                            {c.network.toUpperCase()}
                          </Badge>
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground">
                          {c.source}
                        </TableCell>
                        <TableCell>
                          {c.destination ? (
                            <EllipsisCell
                              text={c.destination}
                              className="tabular-mono max-w-[240px] text-[12px] text-foreground"
                            />
                          ) : (
                            <span
                              className="cursor-help text-muted-foreground"
                              title={EMPTY_CONN_DEST_HINT}
                            >
                              —
                            </span>
                          )}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px]">
                          ↑ {fmtBytes(c.up)} · ↓ {fmtBytes(c.down)}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px] text-muted-foreground">
                          {fmtDuration(dur)}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right">
                          <Button
                            variant="destructive-outline"
                            size="xs"
                            onClick={() => setKillingConn(c)}
                          >
                            <Unplug />
                            断开
                          </Button>
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>

            <div className="flex flex-col gap-2.5 p-3 md:hidden">
              {conns.map((c) => (
                <div
                  key={`${c.node_id}-${c.id}`}
                  className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/30 p-3"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="tabular-mono text-[12px] font-semibold text-foreground">
                      {nodeNameMap.get(c.node_id) ?? `#${c.node_id}`} / {c.inbound_tag}
                    </span>
                    <Badge variant="default">{c.network.toUpperCase()}</Badge>
                  </div>
                  {c.destination ? (
                    <div className="tabular-mono truncate text-[12px] text-foreground" title={c.destination}>
                      {c.destination}
                    </div>
                  ) : (
                    <div
                      className="cursor-help text-[12px] text-muted-foreground"
                      title={EMPTY_CONN_DEST_HINT}
                    >
                      —
                    </div>
                  )}
                  <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                    <span>
                      ↑ {fmtBytes(c.up)} · ↓ {fmtBytes(c.down)}
                    </span>
                    <Button variant="destructive-outline" size="xs" onClick={() => setKillingConn(c)}>
                      断开
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </>
        )}
      </Card>
        </>
      )}

      <UserFormDialog
        open={editOpen}
        onOpenChange={setEditOpen}
        user={{ id: user.id, name: user.name, note: user.note, enabled: user.enabled }}
      />

      <ConfirmDialog
        open={resetCredOpen}
        onOpenChange={setResetCredOpen}
        title="重置全部协议凭据"
        description={`重置后将为用户「${user.name}」重新生成 UUID、SS2022 密钥、AnyTLS 密码、Socks5 账密与 Snell PSK，并自动推送到关联节点。原有客户端配置将失效。`}
        confirmLabel="确认重置"
        destructive
        loading={resetCredMut.isPending}
        onConfirm={() => void handleResetCreds()}
      />

      <ConfirmDialog
        open={resetSubOpen}
        onOpenChange={setResetSubOpen}
        title="重置订阅链接"
        description={`重置后用户「${user.name}」的订阅令牌将立即更换，旧订阅链接立即失效，不影响已配置的协议凭据。`}
        confirmLabel="确认重置"
        destructive
        loading={resetSubMut.isPending}
        onConfirm={() => void handleResetSubToken()}
      />

      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={setDeleteOpen}
        title="删除用户"
        description={`确定删除用户「${user.name}」吗？删除后该用户的所有协议凭据与入站关联将被永久移除，并立即推送配置更新至关联节点。`}
        confirmLabel="确认删除"
        destructive
        loading={deleteMut.isPending}
        onConfirm={() => void handleDelete()}
      />

      <ConfirmDialog
        open={killingConn !== null}
        onOpenChange={(v) => {
          if (!v) setKillingConn(null)
        }}
        title="断开实时连接"
        description={
          killingConn
            ? killingConn.destination
              ? `将向节点「${nodeNameMap.get(killingConn.node_id) ?? `#${killingConn.node_id}`}」下发断开指令，目标：${killingConn.destination}`
              : `将向节点「${nodeNameMap.get(killingConn.node_id) ?? `#${killingConn.node_id}`}」下发断开指令，连接：${killingConn.id}`
            : ''
        }
        confirmLabel="确认断开"
        destructive
        loading={killConnMut.isPending}
        onConfirm={() => void handleConfirmKillConn()}
      />
    </div>
  )
}
