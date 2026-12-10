import { useMemo, useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { ArrowLeft, Pencil, Power, Trash2, Users } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import {
  useDeleteUser,
  useResetUserCredentials,
  useResetUserSubToken,
  useUpdateUser,
  useUser,
  useUsers,
} from '@/api/users'
import { useKillConn } from '@/api/conns'
import { ApiError } from '@/api/http'
import type { AggregatedConn } from '@/api/types'
import { fmtBytes, fmtTime } from '@/lib/format'
import { Button } from '@/components/ui/button'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Card, CardContent } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { UserSubscriptionCard } from '@/components/users/UserSubscriptionCard'
import { UserPlansCard } from '@/components/users/UserPlansCard'
import { UserPortalConfigCard } from '@/components/users/UserPortalConfigCard'
import { UserAccessLogTab } from '@/components/users/UserAccessLogTab'
import { UserOnlineIPsCard } from '@/components/users/UserOnlineIPsCard'
import { UserAccessRulesCard } from '@/components/users/UserAccessRulesCard'
import { UserFormDialog } from './UserFormDialog'
import { UserCredentialsCard } from './users/UserCredentialsCard'
import { UserTrafficAndInboundsGrid } from './users/UserTrafficAndInboundsGrid'
import { UserOnlineConnsCard, UserOnlineNodesCard } from './users/UserOnlineConnsCard'
import { useUserAssignedInbounds } from './users/useUserAssignedInbounds'

export function UserDetailPage({ userId }: { userId: number }) {
  const navigate = useNavigate()
  const [detailTab, setDetailTab] = useState<'overview' | 'access'>('overview')
  const [editOpen, setEditOpen] = useState(false)
  const [resetCredOpen, setResetCredOpen] = useState(false)
  const [resetSubOpen, setResetSubOpen] = useState(false)
  const [deleteOpen, setDeleteOpen] = useState(false)
  const [killingConn, setKillingConn] = useState<AggregatedConn | null>(null)

  const userQ = useUser(userId)
  const hasUser = Boolean(userQ.data)
  // WEB-10：当 GET /api/users/:id 已包含 today_up/month_up 汇总字段时不再拉取全量 useUsers()
  const needsFallbackListSummary = hasUser && userQ.data?.today_up === undefined
  const usersListQ = useUsers({ enabled: needsFallbackListSummary })
  const nodesQ = useNodes()

  const updateMut = useUpdateUser(userId)
  const resetCredMut = useResetUserCredentials(userId)
  const resetSubMut = useResetUserSubToken(userId)
  const deleteMut = useDeleteUser()
  const killConnMut = useKillConn()

  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const nodeNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const n of nodes) m.set(n.id, n.name)
    return m
  }, [nodes])

  const assignedInboundsState = useUserAssignedInbounds(userId, hasUser, nodeNameMap)

  const trafficSummary = useMemo(() => {
    const u = userQ.data
    if (u && u.today_up !== undefined && u.today_down !== undefined) {
      return {
        today_up: u.today_up,
        today_down: u.today_down,
        month_up: u.month_up ?? 0,
        month_down: u.month_down ?? 0,
      }
    }
    const found = (usersListQ.data?.users ?? []).find((item) => item.id === userId)
    if (!found) return null
    return {
      today_up: found.today_up,
      today_down: found.today_down,
      month_up: found.month_up,
      month_down: found.month_down,
    }
  }, [userQ.data, usersListQ.data?.users, userId])

  if (userQ.isLoading) {
    return (
      <div className="flex flex-col gap-5">
        <Skeleton className="h-4 w-24" />
        <Skeleton className="h-9 w-64" />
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
    if (isNotFound) {
      return (
        <div className="flex flex-col gap-4">
          <Link
            to="/users"
            className="inline-flex items-center gap-1.5 text-[13px] font-medium text-muted-foreground hover:text-foreground"
          >
            <ArrowLeft className="size-3.5" />
            返回用户列表
          </Link>
          <Card>
            <CardContent className="p-0">
              <EmptyState
                icon={<Users />}
                title="用户不存在"
                description="该用户可能已被删除，或链接中的用户 ID 无效。"
                action={
                  <Button variant="outline" onClick={() => void navigate({ to: '/users' })}>
                    返回用户列表
                  </Button>
                }
              />
            </CardContent>
          </Card>
        </div>
      )
    }
    return (
      <ErrorState
        title="加载用户详情失败"
        message={userQ.error instanceof Error ? userQ.error.message : '请稍后重试'}
        onRetry={() => void userQ.refetch()}
      />
    )
  }

  const user = userQ.data

  const handleToggleEnabled = async () => {
    try {
      await updateMut.mutateAsync({ enabled: !user.enabled })
      toast.success(user.enabled ? `已暂停用户「${user.name}」` : `已恢复启用「${user.name}」`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '操作失败')
    }
  }

  const handleResetCredentials = async () => {
    try {
      await resetCredMut.mutateAsync()
      toast.success('所有协议凭据已重置，已触发节点同步并断开旧连接')
      setResetCredOpen(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '重置凭据失败')
    }
  }

  const handleResetSubToken = async () => {
    try {
      await resetSubMut.mutateAsync()
      toast.success('订阅令牌已重置，旧订阅链接已立即失效')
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
      toast.error(err instanceof Error ? err.message : '删除失败')
    }
  }

  const handleKillConn = async () => {
    if (!killingConn) return
    try {
      await killConnMut.mutateAsync({
        nodeId: killingConn.node_id,
        req: { ids: [killingConn.id] },
      })
      toast.success('已断开所选连接')
      setKillingConn(null)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '断开连接失败')
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-col gap-3">
        <Link
          to="/users"
          className="inline-flex w-fit items-center gap-1.5 text-[12.5px] font-medium text-muted-foreground hover:text-foreground"
        >
          <ArrowLeft className="size-3.5" />
          用户
        </Link>

        <div className="flex flex-wrap items-start justify-between gap-3">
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
              {trafficSummary && (
                <>
                  <span>·</span>
                  <span className="tabular-mono">
                    今日 {fmtBytes(trafficSummary.today_up + trafficSummary.today_down)}
                  </span>
                  <span>·</span>
                  <span className="tabular-mono">
                    本月 {fmtBytes(trafficSummary.month_up + trafficSummary.month_down)}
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
              {user.enabled ? '暂停' : '启用'}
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
          assignedInbounds={assignedInboundsState.assignedInbounds}
          nodes={nodes}
        />
      ) : (
        <>
          <UserOnlineNodesCard user={user} nodeNameMap={nodeNameMap} />
          <UserOnlineIPsCard user={user} />
          <UserAccessRulesCard userId={user.id} />
          <UserPlansCard userId={user.id} />
          <UserSubscriptionCard
            user={user}
            onRequestResetToken={() => setResetSubOpen(true)}
          />
          <UserPortalConfigCard user={user} />
          <UserCredentialsCard user={user} onRequestReset={() => setResetCredOpen(true)} />
          <UserTrafficAndInboundsGrid
            userId={userId}
            assignedInbounds={assignedInboundsState.assignedInbounds}
            hasPlans={assignedInboundsState.hasPlans}
            inboundsLoading={assignedInboundsState.isLoading}
            inboundsError={assignedInboundsState.isError}
            inboundsErrorObj={assignedInboundsState.error}
            onRefetchInbounds={assignedInboundsState.refetch}
          />
          <UserOnlineConnsCard
            userId={userId}
            nodeNameMap={nodeNameMap}
            onKillConn={setKillingConn}
          />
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
        title="重置所有协议凭据"
        description={`将重新生成「${user.name}」的 VLESS UUID、SS2022 密钥、AnyTLS 密码、Socks5 密码、Snell PSK 与 ShadowTLS v3 密码。客户端必须重新导入配置或刷新订阅，现有连接将立即断开。`}
        confirmLabel="确认重置"
        destructive
        loading={resetCredMut.isPending}
        onConfirm={() => void handleResetCredentials()}
      />

      <ConfirmDialog
        open={resetSubOpen}
        onOpenChange={setResetSubOpen}
        title="重置订阅令牌"
        description={`将重新生成「${user.name}」的订阅链接令牌。旧订阅 URL 将立即返回 404，需向用户分发新的订阅链接；不影响已导入客户端的代理凭据。`}
        confirmLabel="确认重置"
        destructive
        loading={resetSubMut.isPending}
        onConfirm={() => void handleResetSubToken()}
      />

      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={setDeleteOpen}
        title={`删除用户「${user.name}」`}
        description="删除后该用户将立即从所有入站移除并断开现有连接，此操作不可撤销。"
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
        title="断开此连接"
        description={
          killingConn
            ? `确定断开连接 ${killingConn.destination || killingConn.id}（来源 ${killingConn.source}）吗？`
            : ''
        }
        confirmLabel="确认断开"
        destructive
        loading={killConnMut.isPending}
        onConfirm={() => void handleKillConn()}
      />
    </div>
  )
}
