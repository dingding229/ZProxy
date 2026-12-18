import { Suspense, lazy, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { AlertTriangle, CheckSquare, MoreHorizontal, Pencil, Plus, Search, Trash2, Users } from 'lucide-react'
import { toast } from 'sonner'
import { useDeleteUser, useUsers, type BatchUserAction } from '@/api/users'
import type { UserListItem } from '@/api/types'
import { fmtBytes, fmtTime } from '@/lib/format'
import { useUrlParam, useUrlSearchParam } from '@/lib/useUrlParams'
import { localDay } from '@/lib/planExpiry'
import { formatExpiryRemaining } from '@/lib/plans'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Card, CardContent } from '@/components/ui/card'
import { QuotaProgressBar } from '@/components/common/QuotaProgressBar'
import { EllipsisCell, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { SegmentedControl } from '@/components/ui/tabs'
import { Skeleton } from '@/components/ui/skeleton'
import { SlowLoadHint } from '@/components/ui/slow-load-hint'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { UserFormDialog, type EditableUser } from './UserFormDialog'

const UserBatchDialog = lazy(() =>
  import('./users/UserBatchDialog').then((m) => ({ default: m.UserBatchDialog })),
)

type StatusFilter = 'all' | 'enabled' | 'disabled'

const USER_PAGE_SIZE = 50

export function UsersPage() {
  const navigate = useNavigate()
  const [search, setSearch, searchIme] = useUrlSearchParam('q')
  const [statusFilter, setStatusFilter] = useUrlParam<StatusFilter>('status', 'all', [
    'all',
    'enabled',
    'disabled',
  ] as const)
  const [page, setPage] = useState(1)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [editingUser, setEditingUser] = useState<EditableUser | null>(null)
  const [deletingUser, setDeletingUser] = useState<UserListItem | null>(null)
  const [selectedIds, setSelectedIds] = useState<number[]>([])
  const [mobileSelectMode, setMobileSelectMode] = useState(false)
  const [batchAction, setBatchAction] = useState<BatchUserAction | null>(null)
  const [moreMenuOpen, setMoreMenuOpen] = useState(false)
  const moreMenuRef = useRef<HTMLDivElement>(null)

  const usersQ = useUsers({ refetchInterval: 10_000 })
  const deleteMut = useDeleteUser()

  const users = useMemo(() => usersQ.data?.users ?? [], [usersQ.data?.users])

  // 自动移出已被删除的用户 ID
  useEffect(() => {
    if (!usersQ.data) return
    const valid = new Set(users.map((u) => u.id))
    setSelectedIds((prev) => {
      const next = prev.filter((id) => valid.has(id))
      return next.length === prev.length ? prev : next
    })
  }, [users, usersQ.data])

  // 点击外部关闭「更多」批量菜单
  useEffect(() => {
    if (!moreMenuOpen) return
    const onDocClick = (e: MouseEvent) => {
      if (moreMenuRef.current && !moreMenuRef.current.contains(e.target as Node)) {
        setMoreMenuOpen(false)
      }
    }
    document.addEventListener('mousedown', onDocClick)
    return () => document.removeEventListener('mousedown', onDocClick)
  }, [moreMenuOpen])

  const selectedSet = useMemo(() => new Set(selectedIds), [selectedIds])
  const { enabledCount, disabledCount, onlineCount } = useMemo(() => {
    let enabled = 0
    let online = 0
    for (const u of users) {
      if (u.enabled) enabled += 1
      if (u.online) online += 1
    }
    return {
      enabledCount: enabled,
      disabledCount: users.length - enabled,
      onlineCount: online,
    }
  }, [users])

  useEffect(() => {
    setPage(1)
  }, [search, statusFilter])

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return users.filter((u) => {
      if (statusFilter === 'enabled' && !u.enabled) return false
      if (statusFilter === 'disabled' && u.enabled) return false
      if (q && !`${u.name} ${u.note}`.toLowerCase().includes(q)) return false
      return true
    })
  }, [users, search, statusFilter])

  const totalPages = Math.max(1, Math.ceil(filtered.length / USER_PAGE_SIZE))
  const safePage = Math.min(page, totalPages)
  const pagedUsers = useMemo(
    () => filtered.slice((safePage - 1) * USER_PAGE_SIZE, safePage * USER_PAGE_SIZE),
    [filtered, safePage],
  )

  const allFilteredSelected =
    filtered.length > 0 && filtered.every((u) => selectedSet.has(u.id))

  const toggleSelectOne = (id: number) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    )
  }

  const toggleSelectAllFiltered = () => {
    const filteredIds = filtered.map((u) => u.id)
    if (allFilteredSelected) {
      const removeSet = new Set(filteredIds)
      setSelectedIds((prev) => prev.filter((id) => !removeSet.has(id)))
    } else {
      setSelectedIds((prev) => {
        const merged = new Set(prev)
        for (const id of filteredIds) merged.add(id)
        return Array.from(merged)
      })
    }
  }

  const openBatch = (act: BatchUserAction) => {
    setMoreMenuOpen(false)
    setBatchAction(act)
  }

  const openCreate = () => {
    setEditingUser(null)
    setDialogOpen(true)
  }

  const openEdit = (u: UserListItem) => {
    setEditingUser({ id: u.id, name: u.name, note: u.note, enabled: u.enabled })
    setDialogOpen(true)
  }

  const handleConfirmDelete = async () => {
    if (!deletingUser) return
    try {
      await deleteMut.mutateAsync(deletingUser.id)
      toast.success(`已删除用户「${deletingUser.name}」`)
      setDeletingUser(null)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '删除用户失败')
    }
  }

  return (
    <div className={cn('flex flex-col gap-5', selectedIds.length > 0 && 'pb-28 md:pb-20')}>
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">用户管理</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            每位用户拥有独立的多协议凭据与专属订阅令牌，凭据变更自动热下发
          </p>
        </div>
        <Button variant="default" onClick={openCreate}>
          <Plus />
          新建用户
        </Button>
      </div>

      {usersQ.isLoading && users.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col gap-3">
            <Skeleton className="h-8 w-64" />
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-11 w-full" />
            ))}
            <SlowLoadHint loading={usersQ.isLoading && users.length === 0} onRetry={() => void usersQ.refetch()} />
          </CardContent>
        </Card>
      ) : usersQ.isError ? (
        <ErrorState
          title="加载用户列表失败"
          message={usersQ.error instanceof Error ? usersQ.error.message : '请稍后重试'}
          onRetry={() => void usersQ.refetch()}
        />
      ) : users.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Users />}
              title="还没有任何用户"
              description="创建第一个用户后，系统将自动生成各协议凭据并下发到已关联的入站。"
              action={
                <Button variant="default" onClick={openCreate}>
                  <Plus />
                  新建第一个用户
                </Button>
              }
            />
          </CardContent>
        </Card>
      ) : (
        <Card>
          <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-border px-4 py-3 md:px-5">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-full sm:w-auto">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-subtle" />
                <Input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  {...searchIme}
                  placeholder="搜索用户名或备注..."
                  className="w-full pl-8 sm:w-[220px]"
                />
              </div>
              <SegmentedControl
                value={statusFilter}
                onChange={setStatusFilter}
                items={[
                  { value: 'all', label: `全部 (${users.length})` },
                  { value: 'enabled', label: `启用 (${enabledCount})` },
                  { value: 'disabled', label: `已暂停 (${disabledCount})` },
                ]}
              />
            </div>
            <div className="flex items-center gap-2">
              <Button
                variant="outline"
                size="xs"
                className="md:hidden"
                onClick={() => {
                  setMobileSelectMode((v) => {
                    if (v) setSelectedIds([])
                    return !v
                  })
                }}
              >
                <CheckSquare className="size-3.5" />
                {mobileSelectMode ? '完成选择' : '选择'}
              </Button>
              <span className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground">
                共 {filtered.length} 名用户 · {onlineCount} 人在线
              </span>
            </div>
          </div>

          <div className="hidden md:block">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[36px] pr-0" title="全选当前筛选的全部用户">
                    <Checkbox
                      ariaLabel="全选当前筛选的全部用户"
                      checked={allFilteredSelected}
                      onChange={toggleSelectAllFiltered}
                    />
                  </TableHead>
                  <TableHead className="w-[15%]">用户</TableHead>
                  <TableHead className="w-[8%] whitespace-nowrap">状态</TableHead>
                  <TableHead className="w-[19%]">套餐 / 流量</TableHead>
                  <TableHead className="w-[10%] whitespace-nowrap">到期</TableHead>
                  <TableHead className="w-[9%] whitespace-nowrap">在线</TableHead>
                  <TableHead className="w-[11%] whitespace-nowrap text-right">本月流量</TableHead>
                  <TableHead className="w-[10%] whitespace-nowrap">最近活跃</TableHead>
                  <TableHead className="w-[16%] whitespace-nowrap text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={9} className="py-10 text-center text-muted-foreground">
                      没有匹配的用户
                    </TableCell>
                  </TableRow>
                ) : (
                  pagedUsers.map((u) => {
                    const monthTotal = u.month_up + u.month_down
                    const plans = u.plans ?? []
                    const primaryPlan =
                      plans.find((p) => p.status === 'active') ?? plans[0] ?? null
                    const extraPlanCount = plans.length > 1 ? plans.length - 1 : 0
                    const hasActivePlan = plans.some((p) => p.status === 'active')
                    const allExhausted =
                      plans.length > 0 && !hasActivePlan && plans.some((p) => p.status === 'exhausted')
                    const allExpired =
                      plans.length > 0 &&
                      !hasActivePlan &&
                      !allExhausted &&
                      plans.some((p) => p.status === 'expired')

                    const totalQuota =
                      primaryPlan && primaryPlan.quota_bytes > 0
                        ? primaryPlan.quota_bytes + Math.max(0, primaryPlan.extra_bytes)
                        : 0
                    const expInfo = primaryPlan
                      ? formatExpiryRemaining(primaryPlan.expires_at)
                      : null

                    return (
                      <TableRow
                        key={u.id}
                        className="cursor-pointer"
                        onClick={() => void navigate({ to: '/users/$userId', params: { userId: String(u.id) } })}
                      >
                        <TableCell className="pr-0" onClick={(e) => e.stopPropagation()}>
                          <Checkbox
                            ariaLabel={`选择用户 ${u.name}`}
                            checked={selectedSet.has(u.id)}
                            onChange={() => toggleSelectOne(u.id)}
                          />
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <div className="flex items-center gap-1.5 font-semibold text-foreground">
                            <span>{u.name}</span>
                            {u.sub_risk === 'warn' && (
                              <span
                                title="订阅疑似泄露：最近统计窗口内拉取来源 IP 或国家数超过阈值"
                                aria-label="订阅疑似泄露"
                                className="inline-flex items-center text-warning"
                              >
                                <AlertTriangle className="size-3.5 shrink-0" />
                              </span>
                            )}
                          </div>
                          {u.note && (
                            <EllipsisCell
                              text={u.note}
                              className="mt-0.5 max-w-[180px] text-[12px] text-muted-foreground"
                            />
                          )}
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <div className="flex flex-wrap items-center gap-1">
                            {u.enabled ? (
                              <Badge variant="success">启用</Badge>
                            ) : (
                              <Badge variant="default">已暂停</Badge>
                            )}
                            {allExhausted && <Badge variant="warning">已用尽</Badge>}
                            {allExpired && <Badge variant="destructive">已到期</Badge>}
                          </div>
                        </TableCell>
                        <TableCell>
                          {!primaryPlan ? (
                            <Badge variant="warning" className="text-[11px]">
                              未绑定套餐 · 无节点
                            </Badge>
                          ) : (
                            <div className="flex flex-col gap-1">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="max-w-[140px] truncate text-[12px] font-medium text-foreground">
                                  {primaryPlan.plan_name || `套餐 #${primaryPlan.plan_id}`}
                                </span>
                                {extraPlanCount > 0 && (
                                  <Badge variant="teal" className="tabular-mono px-1.5 py-0 text-[10px]">
                                    +{extraPlanCount}
                                  </Badge>
                                )}
                                {!hasActivePlan && (
                                  <Badge variant="destructive" className="px-1.5 py-0 text-[10px]">
                                    {allExpired ? '套餐已过期 · 无节点' : '无生效套餐 · 无节点'}
                                  </Badge>
                                )}
                              </div>
                              <QuotaProgressBar
                                usedBytes={primaryPlan.used_bytes}
                                quotaBytes={totalQuota}
                                exceeded={primaryPlan.status === 'exhausted'}
                                compact
                              />
                            </div>
                          )}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
                          {!primaryPlan || !expInfo ? (
                            <span className="text-muted-foreground">—</span>
                          ) : primaryPlan.expires_at <= 0 ? (
                            <span className="text-muted-foreground">永久</span>
                          ) : (
                            <div
                              className={cn(
                                expInfo.expired
                                  ? 'font-semibold text-destructive'
                                  : expInfo.warn
                                    ? 'font-semibold text-warning'
                                    : 'text-foreground',
                              )}
                              title={localDay(new Date(primaryPlan.expires_at * 1000))}
                            >
                              <div>{expInfo.label}</div>
                              <div className="text-[11px] font-normal text-muted-foreground">
                                {localDay(new Date(primaryPlan.expires_at * 1000))}
                              </div>
                            </div>
                          )}
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          {u.online ? (
                            <Badge variant="teal" className="tabular-mono">
                              <StatusDot variant="success" />
                              在线 · {u.online_conns}
                            </Badge>
                          ) : (
                            <span className="text-[12px] text-muted-foreground">离线</span>
                          )}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-right">
                          <span className="font-medium text-foreground">{fmtBytes(monthTotal)}</span>
                        </TableCell>
                        <TableCell
                          className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground"
                          title={u.last_active_at > 0 ? fmtTime(u.last_active_at, 'full') : undefined}
                        >
                          {u.last_active_at > 0 ? fmtTime(u.last_active_at, 'relative') : '从未'}
                        </TableCell>
                        <TableCell
                          className="whitespace-nowrap text-right"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <div className="inline-flex items-center gap-1.5">
                            <Link
                              to="/users/$userId"
                              params={{ userId: String(u.id) }}
                              className="inline-flex h-[28px] items-center whitespace-nowrap rounded-[6px] border border-border-strong bg-card px-2.5 text-[12px] font-medium text-foreground hover:bg-accent"
                            >
                              详情
                            </Link>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              title="编辑用户"
                              aria-label={`编辑 ${u.name}`}
                              onClick={() => openEdit(u)}
                            >
                              <Pencil />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                              title="删除用户"
                              aria-label={`删除 ${u.name}`}
                              onClick={() => setDeletingUser(u)}
                            >
                              <Trash2 />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    )
                  })
                )}
              </TableBody>
            </Table>
          </div>

          <div className="flex flex-col gap-2.5 p-3 md:hidden">
            {filtered.length === 0 ? (
              <div className="py-8 text-center text-[13px] text-muted-foreground">没有匹配的用户</div>
            ) : (
              pagedUsers.map((u) => {
                const isSelected = selectedSet.has(u.id)
                return (
                <div
                  key={u.id}
                  onClick={() => {
                    if (mobileSelectMode) {
                      toggleSelectOne(u.id)
                    } else {
                      void navigate({ to: '/users/$userId', params: { userId: String(u.id) } })
                    }
                  }}
                  className={cn(
                    'flex flex-col gap-2 rounded-[10px] border bg-card p-3.5 active:bg-accent/60',
                    isSelected ? 'border-primary ring-1 ring-primary/30' : 'border-border',
                  )}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-2">
                      {mobileSelectMode && (
                        <div onClick={(e) => e.stopPropagation()}>
                          <Checkbox
                            ariaLabel={`选择用户 ${u.name}`}
                            checked={isSelected}
                            onChange={() => toggleSelectOne(u.id)}
                          />
                        </div>
                      )}
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 truncate text-[14px] font-semibold text-foreground">
                          <span className="truncate">{u.name}</span>
                          {u.sub_risk === 'warn' && (
                            <span
                              title="订阅疑似泄露"
                              aria-label="订阅疑似泄露"
                              className="inline-flex shrink-0 items-center text-warning"
                            >
                              <AlertTriangle className="size-3.5" />
                            </span>
                          )}
                        </div>
                        {u.note && (
                          <div className="truncate text-[12px] text-muted-foreground">{u.note}</div>
                        )}
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      {u.online ? (
                        <Badge variant="teal" className="tabular-mono">
                          <StatusDot variant="success" />
                          在线 · {u.online_conns}
                        </Badge>
                      ) : (
                        <Badge variant={u.enabled ? 'success' : 'default'}>
                          {u.enabled ? '启用' : '已暂停'}
                        </Badge>
                      )}
                    </div>
                  </div>
                  <div className="tabular-mono flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-[12px] text-muted-foreground">
                    <span>今日 {fmtBytes(u.today_up + u.today_down)}</span>
                    <span>本月 {fmtBytes(u.month_up + u.month_down)}</span>
                    <span>活跃 {u.last_active_at > 0 ? fmtTime(u.last_active_at, 'relative') : '从未'}</span>
                  </div>
                  <div
                    className="flex items-center justify-end gap-1.5 border-t border-border pt-2"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <Link to="/users/$userId" params={{ userId: String(u.id) }}>
                      <Button variant="outline" size="xs">
                        详情
                      </Button>
                    </Link>
                    <Button variant="outline" size="xs" onClick={() => openEdit(u)}>
                      <Pencil />
                      编辑
                    </Button>
                    <Button variant="destructive-outline" size="xs" onClick={() => setDeletingUser(u)}>
                      <Trash2 />
                      删除
                    </Button>
                  </div>
                </div>
                )
              })
            )}
          </div>
          {totalPages > 1 && (
            <div className="flex items-center justify-between border-t border-border px-4 py-2.5 text-[12px] text-muted-foreground">
              <span>
                共 {filtered.length} 位用户，第 {safePage} / {totalPages} 页
                {selectedIds.length > 0 ? ` · 已选 ${selectedIds.length} 人` : ''}
              </span>
              <div className="flex items-center gap-1.5">
                <Button
                  variant="outline"
                  size="xs"
                  disabled={safePage <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  上一页
                </Button>
                <Button
                  variant="outline"
                  size="xs"
                  disabled={safePage >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                >
                  下一页
                </Button>
              </div>
            </div>
          )}
        </Card>
      )}

      {/* 底部批量操作浮动栏（移动端避开底部导航，390px 零横向溢出） */}
      {selectedIds.length > 0 && (
        <div
          data-testid="user-batch-bar"
          className="fixed inset-x-3 bottom-[72px] z-30 flex flex-wrap items-center justify-between gap-2 rounded-[12px] border border-border-strong bg-card px-3.5 py-2.5 shadow-[var(--shadow-popover)] md:inset-x-auto md:bottom-5 md:left-1/2 md:-translate-x-1/2"
        >
          <span className="tabular-mono shrink-0 text-[13px] font-semibold text-foreground">
            已选 {selectedIds.length} 人
          </span>
          <div className="flex flex-wrap items-center gap-1.5">
            <Button variant="outline" size="xs" onClick={() => openBatch('enable')}>
              启用
            </Button>
            <Button variant="outline" size="xs" onClick={() => openBatch('disable')}>
              停用
            </Button>
            <Button variant="outline" size="xs" onClick={() => openBatch('renew')}>
              续期
            </Button>
            <Button variant="outline" size="xs" onClick={() => openBatch('add_traffic')}>
              加流量
            </Button>
            <div className="relative" ref={moreMenuRef}>
              <Button
                variant="outline"
                size="xs"
                aria-haspopup="menu"
                aria-expanded={moreMenuOpen}
                onClick={() => setMoreMenuOpen((v) => !v)}
              >
                <MoreHorizontal className="size-3.5" />
                更多
              </Button>
              {moreMenuOpen && (
                <div
                  role="menu"
                  className="absolute bottom-full right-0 z-40 mb-1.5 w-36 rounded-[8px] border border-border bg-card p-1 shadow-[var(--shadow-popover)]"
                >
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => openBatch('assign_plan')}
                    className="flex w-full cursor-pointer items-center rounded-[6px] px-2.5 py-1.5 text-left text-[12.5px] text-foreground hover:bg-muted"
                  >
                    开通套餐
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => openBatch('change_plan')}
                    className="flex w-full cursor-pointer items-center rounded-[6px] px-2.5 py-1.5 text-left text-[12.5px] text-foreground hover:bg-muted"
                  >
                    换套餐
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => openBatch('reset_usage')}
                    className="flex w-full cursor-pointer items-center rounded-[6px] px-2.5 py-1.5 text-left text-[12.5px] text-foreground hover:bg-muted"
                  >
                    重置用量
                  </button>
                  <div className="my-1 border-t border-border" />
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => openBatch('delete')}
                    className="flex w-full cursor-pointer items-center rounded-[6px] px-2.5 py-1.5 text-left text-[12.5px] text-destructive hover:bg-destructive-soft"
                  >
                    删除
                  </button>
                </div>
              )}
            </div>
            <Button
              variant="ghost"
              size="xs"
              onClick={() => {
                setSelectedIds([])
                setMobileSelectMode(false)
              }}
            >
              取消选择
            </Button>
          </div>
        </div>
      )}

      {batchAction !== null && (
        <Suspense fallback={null}>
          <UserBatchDialog
            open={batchAction !== null}
            onOpenChange={(v) => {
              if (!v) setBatchAction(null)
            }}
            action={batchAction}
            userIds={selectedIds}
            onCompleted={(resp, act) => {
              if (act === 'delete') {
                const deletedSet = new Set(
                  resp.results.filter((r) => r.status === 'ok').map((r) => r.user_id),
                )
                setSelectedIds((prev) => prev.filter((id) => !deletedSet.has(id)))
              }
            }}
          />
        </Suspense>
      )}

      <UserFormDialog open={dialogOpen} onOpenChange={setDialogOpen} user={editingUser} />

      <ConfirmDialog
        open={deletingUser !== null}
        onOpenChange={(v) => {
          if (!v) setDeletingUser(null)
        }}
        title="删除用户"
        description={`确定删除用户「${deletingUser?.name ?? ''}」吗？删除后该用户的所有协议凭据与入站关联将被永久移除，并立即推送配置更新至关联服务器。`}
        confirmLabel="确认删除"
        destructive
        loading={deleteMut.isPending}
        onConfirm={() => void handleConfirmDelete()}
      />
    </div>
  )
}
