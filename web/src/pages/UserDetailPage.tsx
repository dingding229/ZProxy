import { infrastructureLabel } from '@/lib/connDisplay'
import { Suspense, lazy, useMemo, useState } from 'react'
import { Link, useNavigate, useSearch } from '@tanstack/react-router'
import { ArrowLeft, Pencil, Power, Trash2, Users } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useUserSubscription } from '@/api/subscriptions'
import {
  useDeleteUser,
  useResetUserCredentials,
  useResetUserSubToken,
  useUpdateUser,
  useUser,
} from '@/api/users'
import { useKillConn } from '@/api/conns'
import { ApiError } from '@/api/http'
import type { AggregatedConn } from '@/api/types'
import { fmtBytes, fmtTime } from '@/lib/format'
import { Button } from '@/components/ui/button'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Card, CardContent } from '@/components/ui/card'
import { CopyButton } from '@/components/ui/copy-button'
import { DetailPageHeader } from '@/components/ui/detail-page-header'
import { Skeleton } from '@/components/ui/skeleton'
import { SlowLoadHint } from '@/components/ui/slow-load-hint'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Tabs } from '@/components/ui/tabs'
import { UserPlansCard } from '@/components/users/UserPlansCard'
import { UserTrafficAndInboundsGrid } from './users/UserTrafficAndInboundsGrid'
import { UserOnlineConnsCard, UserOnlineNodesCard } from './users/UserOnlineConnsCard'
import { useUserAssignedInbounds } from './users/useUserAssignedInbounds'

const UserSubscriptionCard = lazy(() =>
  import('@/components/users/UserSubscriptionCard').then((m) => ({
    default: m.UserSubscriptionCard,
  })),
)
const UserPortalConfigCard = lazy(() =>
  import('@/components/users/UserPortalConfigCard').then((m) => ({
    default: m.UserPortalConfigCard,
  })),
)
const UserExtSourcesCard = lazy(() =>
  import('@/components/users/UserExtSourcesCard').then((m) => ({
    default: m.UserExtSourcesCard,
  })),
)
const UserAccessLogTab = lazy(() =>
  import('@/components/users/UserAccessLogTab').then((m) => ({ default: m.UserAccessLogTab })),
)
const UserOnlineIPsCard = lazy(() =>
  import('@/components/users/UserOnlineIPsCard').then((m) => ({ default: m.UserOnlineIPsCard })),
)
const UserAccessRulesCard = lazy(() =>
  import('@/components/users/UserAccessRulesCard').then((m) => ({
    default: m.UserAccessRulesCard,
  })),
)
const UserFormDialog = lazy(() =>
  import('./UserFormDialog').then((m) => ({ default: m.UserFormDialog })),
)
const UserCredentialsCard = lazy(() =>
  import('./users/UserCredentialsCard').then((m) => ({ default: m.UserCredentialsCard })),
)

type UserDetailTab = 'overview' | 'credentials' | 'limits' | 'access'

const USER_DETAIL_TABS: Array<{ value: UserDetailTab; label: string }> = [
  { value: 'overview', label: '概览' },
  { value: 'credentials', label: '订阅与凭据' },
  { value: 'limits', label: '限制与规则' },
  { value: 'access', label: '访问记录' },
]

export function UserDetailPage({ userId }: { userId: number }) {
  const navigate = useNavigate()
  const search = useSearch({ strict: false }) as { tab?: UserDetailTab }
  const detailTab: UserDetailTab =
    search.tab && USER_DETAIL_TABS.some((t) => t.value === search.tab)
      ? search.tab
      : 'overview'
  const setDetailTab = (tab: UserDetailTab) => {
    void navigate({
      to: '/users/$userId',
      params: { userId: String(userId) },
      search: tab === 'overview' ? {} : { tab },
      replace: true,
    })
  }
  const [editOpen, setEditOpen] = useState(false)
  const [resetCredOpen, setResetCredOpen] = useState(false)
  const [resetSubOpen, setResetSubOpen] = useState(false)
  const [deleteOpen, setDeleteOpen] = useState(false)
  const [killingConn, setKillingConn] = useState<AggregatedConn | null>(null)

  const userQ = useUser(userId)
  const hasUser = Boolean(userQ.data)
  const subQ = useUserSubscription(userId, { enabled: hasUser })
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
  const editDialogUser = useMemo(() => {
    const u = userQ.data
    if (!u) return null
    return { id: u.id, name: u.name, note: u.note, enabled: u.enabled }
  }, [userQ.data])

  if (userQ.isLoading) {
    return (
      <div className="flex flex-col gap-5">
        <Skeleton className="h-4 w-24" />
        <Skeleton className="h-9 w-64" />
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Card><CardContent><Skeleton className="h-[240px] w-full" /></CardContent></Card>
          <Card><CardContent><Skeleton className="h-[240px] w-full" /></CardContent></Card>
        </div>
        <SlowLoadHint loading={userQ.isLoading} onRetry={() => void userQ.refetch()} />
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
      toast.success('所有协议凭据已重置，已触发服务器同步并断开旧连接')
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
      await killConnMut.mutateAsync({ row: killingConn, names: nodeNameMap })
      setKillingConn(null)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '断开连接失败')
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <DetailPageHeader
        title={user.name}
          badges={
            <>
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
            </>
          }
          summary={
            <>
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
              <span>·</span>
              <span className="tabular-mono">
                今日 {fmtBytes(user.today_up + user.today_down)}
              </span>
              <span>·</span>
              <span className="tabular-mono">
                本月 {fmtBytes(user.month_up + user.month_down)}
              </span>
            </>
          }
          actions={
            <>
              {subQ.data?.url && (
                <CopyButton
                  value={subQ.data.url}
                  label="通用订阅链接"
                  variant="outline"
                  size="sm"
                >
                  复制订阅
                </CopyButton>
              )}
              <Button
                variant="outline"
                size="sm"
                onClick={() => void handleToggleEnabled()}
                disabled={updateMut.isPending}
              >
                <Power />
                {user.enabled ? '暂停' : '启用'}
              </Button>
              <Button variant="outline" size="sm" onClick={() => setEditOpen(true)}>
                <Pencil />
                编辑
              </Button>
            <Button variant="destructive-outline" size="sm" onClick={() => setDeleteOpen(true)}>
              <Trash2 />
              删除
            </Button>
          </>
        }
      />

      {/* 页签切换：概览 / 订阅与凭据 / 限制与规则 / 访问记录 */}
      <Tabs
        value={detailTab}
        onChange={setDetailTab}
        items={USER_DETAIL_TABS}
      />

      {detailTab === 'overview' && (
        <>
          <UserPlansCard userId={user.id} />
          <UserTrafficAndInboundsGrid
            userId={userId}
            assignedSubNodes={assignedInboundsState.assignedSubNodes}
            hasPlans={assignedInboundsState.hasPlans}
            hasActivePlan={assignedInboundsState.hasActivePlan}
            inboundsLoading={assignedInboundsState.isLoading}
            inboundsError={assignedInboundsState.isError}
            inboundsErrorObj={assignedInboundsState.error}
            onRefetchInbounds={assignedInboundsState.refetch}
          />
          <UserOnlineNodesCard user={user} nodeNameMap={nodeNameMap} />
          <UserOnlineConnsCard
            userId={userId}
            nodeNameMap={nodeNameMap}
            onKillConn={setKillingConn}
          />
        </>
      )}

      {detailTab === 'credentials' && (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <UserSubscriptionCard
            user={user}
            onRequestResetToken={() => setResetSubOpen(true)}
          />
          <UserCredentialsCard user={user} onRequestReset={() => setResetCredOpen(true)} />
          <UserPortalConfigCard user={user} />
          <UserExtSourcesCard user={user} />
        </Suspense>
      )}

      {detailTab === 'limits' && (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <UserOnlineIPsCard user={user} />
          <UserAccessRulesCard userId={user.id} />
        </Suspense>
      )}

      {detailTab === 'access' && (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <UserAccessLogTab
            userId={user.id}
            assignedInbounds={assignedInboundsState.assignedInbounds}
            nodes={nodes}
          />
        </Suspense>
      )}

      {editOpen && (
        <Suspense fallback={null}>
          <UserFormDialog
            open={editOpen}
            onOpenChange={setEditOpen}
            user={editDialogUser}
          />
        </Suspense>
      )}

      <ConfirmDialog
        open={resetCredOpen}
        onOpenChange={setResetCredOpen}
        title="重置所有协议凭据"
        description={`将重新生成「${user.name}」的全部协议凭据（包括自定义设置的 Socks5 用户名和密码），以及 VLESS UUID、SS2022 密钥、AnyTLS 密码、Snell PSK 与 ShadowTLS v3 密码。客户端必须重新导入配置或刷新订阅，现有连接将立即断开。`}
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
            ? `确定断开连接 ${killingConn.destination || killingConn.id}（来源 ${infrastructureLabel(killingConn) || killingConn.source}）${killingConn.via?.length ? '及沿途转发' : ''}吗？`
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
