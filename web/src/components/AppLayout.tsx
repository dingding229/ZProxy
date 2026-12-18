import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Link, useNavigate, useRouterState } from '@tanstack/react-router'
import {
  Activity,
  ArrowLeftRight,
  ChevronDown,
  FileText,
  Gauge,
  GitBranch,
  GitFork,
  History,
  Inbox,
  KeyRound,
  LayoutGrid,
  ListTree,
  LogOut,
  MoreHorizontal,
  Network,
  Package,
  PanelLeft,
  Search,
  Server,
  Settings,
  ShieldBan,
  ShieldCheck,
  Users,
} from 'lucide-react'
import { toast } from 'sonner'
import { useLogout, type AdminUser } from '@/api/auth'
import { ApiError } from '@/api/http'
import { useMeta } from '@/api/meta'
import { useSystemUpdate } from '@/api/systemUpdate'
import { useErrorLogsSummary } from '@/api/systemLogs'
import { useNodes } from '@/api/nodes'
import { useUsers } from '@/api/users'
import { useForwards } from '@/api/forwards'
import { useAllInbounds } from '@/api/inbounds'
import { useSettings } from '@/api/settings'
import { getInboundDisplayName } from '@/lib/protocols'
import { useTheme, type Theme } from '@/lib/theme'
import { bypassUnsavedGuard } from '@/lib/useDirtyForm'
import { safeGetItem, safeSetItem } from '@/lib/storage'
import { cn } from '@/lib/utils'
import { RAW_SESSION_HINT, rawSessionCount, summarizeNodeStates } from '@/lib/nodeStatus'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { hasOpenModal } from '@/components/ui/modal-shared'
import { SegmentedControl } from '@/components/ui/tabs'
import { StatusDot } from '@/components/ui/badge'
import { ChangePasswordDialog } from './ChangePasswordDialog'
import { CommandPalette } from './CommandPalette'
import { UpdateNoticeDialog } from './UpdateNoticeDialog'
import { UnsavedNavigationBlocker } from './UnsavedNavigationBlocker'

const SIDEBAR_STORAGE_KEY = 'zproxy_sidebar_collapsed'

interface NavItemDef {
  id: string
  label: string
  to: string
  icon: typeof LayoutGrid
  exact?: boolean
  count?: number
  warn?: boolean
  danger?: boolean
}

export function AppLayout({
  user,
  children,
}: {
  user: AdminUser
  children: ReactNode
}) {
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false
    const saved = safeGetItem(SIDEBAR_STORAGE_KEY)
    if (saved !== null) return saved === '1'
    return window.innerWidth >= 768 && window.innerWidth < 1024
  })
  const [userMenuOpen, setUserMenuOpen] = useState(false)
  const [cmdOpen, setCmdOpen] = useState(false)
  const [pwdOpen, setPwdOpen] = useState(false)
  const [moreOpen, setMoreOpen] = useState(false)
  const [updateOpen, setUpdateOpen] = useState(false)
  const userMenuRef = useRef<HTMLDivElement>(null)
  const pathname = useRouterState({ select: (s) => s.location.pathname })
  const navigate = useNavigate()
  const { theme, setTheme } = useTheme()
  const logout = useLogout()

  const nodesQ = useNodes()
  const nodesReady = nodesQ.data !== undefined
  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const { data: usersRes } = useUsers()
  const { data: forwardsRes } = useForwards()
  const { data: inboundsRes } = useAllInbounds()
  useSettings()
  const { data: meta } = useMeta()
  const { data: sysUpdate } = useSystemUpdate()
  const { data: errorSummary } = useErrorLogsSummary()
  const unresolvedErrors = errorSummary?.unresolved_errors ?? 0
  const showUpdateDot = Boolean(sysUpdate?.has_update && !sysUpdate.ignored)
  const users = useMemo(() => usersRes?.users ?? [], [usersRes?.users])
  const forwards = useMemo(() => forwardsRes?.forwards ?? [], [forwardsRes?.forwards])
  const inbounds = useMemo(() => inboundsRes?.inbounds ?? [], [inboundsRes?.inbounds])
  const hasForwardError = forwards.some((f) => f.enabled && f.status === 'error')

  const nodeCounts = useMemo(() => summarizeNodeStates(nodes), [nodes])
  const onlineNodes = nodeCounts.online
  const hasOfflineNode = nodeCounts.offline > 0
  const totalConns = rawSessionCount(nodes)

  const toggleCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev
      safeSetItem(SIDEBAR_STORAGE_KEY, next ? '1' : '0')
      return next
    })
  }

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        if (hasOpenModal()) return
        e.preventDefault()
        setCmdOpen(true)
      }
    }
    const onDocClick = (e: MouseEvent) => {
      if (userMenuRef.current && !userMenuRef.current.contains(e.target as Node)) {
        setUserMenuOpen(false)
      }
    }
    window.addEventListener('keydown', onKey)
    document.addEventListener('mousedown', onDocClick)
    return () => {
      window.removeEventListener('keydown', onKey)
      document.removeEventListener('mousedown', onDocClick)
    }
  }, [])

  const navGroups = useMemo<Array<{ label: string; items: NavItemDef[] }>>(
    () => [
      {
        label: '监控',
        items: [
          { id: 'dashboard', label: '概览', to: '/', icon: LayoutGrid, exact: true },
          { id: 'traffic', label: '流量明细', to: '/traffic', icon: Activity },
          {
            id: 'connections',
            label: '实时连接',
            to: '/connections',
            icon: GitFork,
            count: totalConns > 0 ? totalConns : undefined,
          },
          { id: 'probes', label: '线路质量', to: '/probes', icon: Gauge },
          { id: 'topology', label: '网络拓扑', to: '/topology', icon: Network },
        ],
      },
      {
        label: '资源',
        items: [
          {
            id: 'nodes',
            label: '服务器',
            to: '/nodes',
            icon: Server,
            count: nodesReady ? nodes.length : undefined,
            warn: hasOfflineNode,
          },
          {
            id: 'users',
            label: '用户',
            to: '/users',
            icon: Users,
            count: users.length > 0 ? users.length : undefined,
          },
          { id: 'plans', label: '套餐', to: '/plans', icon: Package },
          { id: 'sub-nodes', label: '订阅节点', to: '/sub-nodes', icon: ListTree },
          { id: 'inbounds', label: '入站', to: '/inbounds', icon: Inbox },
          {
            id: 'forwards',
            label: '转发',
            to: '/forwards',
            icon: ArrowLeftRight,
            count: forwards.length > 0 ? forwards.length : undefined,
            warn: hasForwardError,
          },
          { id: 'certificates', label: '证书', to: '/certificates', icon: ShieldCheck },
          { id: 'routing', label: '出站与分流', to: '/routing', icon: GitBranch },
          { id: 'access-rules', label: '访问规则', to: '/access-rules', icon: ShieldBan },
        ],
      },
      {
        label: '系统',
        items: [
          {
            id: 'logs',
            label: '日志',
            to: '/logs',
            icon: FileText,
            count: unresolvedErrors > 0 ? unresolvedErrors : undefined,
            danger: unresolvedErrors > 0,
          },
          { id: 'history', label: '变更历史', to: '/history', icon: History },
          { id: 'settings', label: '设置', to: '/settings', icon: Settings },
        ],
      },
    ],
    [nodesReady, nodes.length, hasOfflineNode, totalConns, users.length, forwards.length, hasForwardError, unresolvedErrors],
  )

  const isActive = (to: string, exact?: boolean) => {
    if (exact) return pathname === '/' || pathname === ''
    return pathname === to || pathname.startsWith(`${to}/`)
  }

  const breadcrumb = useMemo(() => {
    if (pathname === '/' || pathname === '') return { group: '监控', page: '概览' }
    if (pathname.startsWith('/traffic')) return { group: '监控', page: '流量明细' }
    if (pathname.startsWith('/connections')) return { group: '监控', page: '实时连接' }
    if (pathname.startsWith('/probes')) return { group: '监控', page: '线路质量' }
    if (pathname.startsWith('/topology')) return { group: '监控', page: '网络拓扑' }
    if (pathname.startsWith('/nodes/')) {
      const id = Number(pathname.split('/')[2])
      const node = nodes.find((n) => n.id === id)
      return { group: '资源', page: '服务器', parentTo: '/nodes', detail: node ? node.name : `#${id}` }
    }
    if (pathname.startsWith('/nodes')) return { group: '资源', page: '服务器' }
    if (pathname.startsWith('/users/')) {
      const id = Number(pathname.split('/')[2])
      const u = users.find((x) => x.id === id)
      return { group: '资源', page: '用户', parentTo: '/users', detail: u ? u.name : `#${id}` }
    }
    if (pathname.startsWith('/users')) return { group: '资源', page: '用户' }
    if (pathname.startsWith('/plans')) return { group: '资源', page: '套餐' }
    if (pathname.startsWith('/sub-nodes')) return { group: '资源', page: '订阅节点' }
    if (pathname.startsWith('/inbounds/')) {
      const id = Number(pathname.split('/')[2])
      const ib = inbounds.find((x) => x.id === id)
      return {
        group: '资源',
        page: '入站',
        parentTo: '/inbounds',
        detail: ib ? getInboundDisplayName(ib) : `#${id}`,
      }
    }
    if (pathname.startsWith('/inbounds')) return { group: '资源', page: '入站' }
    if (pathname.startsWith('/forwards/')) {
      const id = Number(pathname.split('/')[2])
      const f = forwards.find((x) => x.id === id)
      return { group: '资源', page: '转发', parentTo: '/forwards', detail: f ? f.name : `#${id}` }
    }
    if (pathname.startsWith('/forwards')) return { group: '资源', page: '转发' }
    if (pathname.startsWith('/certificates/')) {
      const id = Number(pathname.split('/')[2])
      return { group: '资源', page: '证书', parentTo: '/certificates', detail: `#${id}` }
    }
    if (pathname.startsWith('/certificates')) return { group: '资源', page: '证书' }
    if (pathname.startsWith('/routing')) return { group: '资源', page: '出站与分流' }
    if (pathname.startsWith('/access-rules')) return { group: '资源', page: '访问规则' }
    if (pathname.startsWith('/logs') || pathname.startsWith('/audit')) return { group: '系统', page: '日志' }
    if (pathname.startsWith('/history')) return { group: '系统', page: '变更历史' }
    if (pathname.startsWith('/settings')) return { group: '系统', page: '设置' }
    return { group: '监控', page: '概览' }
  }, [pathname, nodes, users, forwards, inbounds])

  const handleLogout = async () => {
    setUserMenuOpen(false)
    setMoreOpen(false)
    try {
      await logout.mutateAsync()
      toast.success('已退出登录')
      bypassUnsavedGuard()
      void navigate({ to: '/login', replace: true })
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        toast.success('已退出登录')
        bypassUnsavedGuard()
        void navigate({ to: '/login', replace: true })
        return
      }
      toast.error(err instanceof Error ? `退出登录失败：${err.message}` : '退出登录失败，请检查网络后重试')
    }
  }

  const themeItems: Array<{ value: Theme; label: string }> = [
    { value: 'light', label: '亮色' },
    { value: 'dark', label: '暗色' },
    { value: 'system', label: '系统' },
  ]

  return (
    <div className="flex min-h-screen bg-background text-foreground">
      {/* Desktop & Tablet Left Sidebar */}
      <aside
        aria-label="主侧栏"
        className={cn(
          'sticky top-0 z-40 hidden h-screen shrink-0 flex-col border-r border-border bg-card transition-[width] duration-150 md:flex',
          collapsed ? 'w-[64px]' : 'w-[232px]',
        )}
      >
        <div
          className={cn(
            'flex flex-col gap-2.5 border-b border-border',
            collapsed ? 'items-center px-2.5 py-3' : 'px-3 pb-2.5 pt-3',
          )}
        >
          <div className={cn('flex min-h-[28px] w-full items-center gap-2', collapsed ? 'justify-center' : 'justify-between')}>
            <Link to="/" className="inline-flex min-w-0 items-center gap-2.5 font-bold text-[15px] tracking-[-0.02em] text-foreground no-underline hover:no-underline">
              <span className="tabular-mono inline-flex size-7 shrink-0 items-center justify-center rounded-[8px] bg-primary text-[12px] font-semibold text-primary-foreground">
                ZP
              </span>
              {!collapsed && <span className="truncate">ZProxy</span>}
            </Link>
            {!collapsed && (
              <Button
                variant="ghost"
                size="icon-sm"
                onClick={toggleCollapsed}
                title="折叠侧栏"
                aria-label="折叠侧栏"
              >
                <PanelLeft />
              </Button>
            )}
          </div>

          <Link
            to="/nodes"
            title={
              nodesReady
                ? `${onlineNodes}/${nodes.length} 服务器在线${nodeCounts.pending > 0 ? `（${nodeCounts.pending} 等待接入）` : ''}`
                : '正在加载服务器状态'
            }
            className={cn(
              'flex items-center gap-2 overflow-hidden whitespace-nowrap rounded-[8px] border border-border bg-muted text-[12px] text-foreground-secondary no-underline transition-colors hover:bg-accent hover:no-underline',
              collapsed ? 'size-10 justify-center p-0' : 'px-2.5 py-1.5',
            )}
          >
            <StatusDot
              variant={
                !nodesReady || nodes.length === 0
                  ? 'muted'
                  : hasOfflineNode
                    ? 'warning'
                    : onlineNodes > 0
                      ? 'success'
                      : 'muted'
              }
            />
            {!collapsed && (
              <span>
                <strong className="tabular-mono font-semibold text-foreground">
                  {nodesReady ? `${onlineNodes}/${nodes.length}` : '—'}
                </strong>{' '}
                服务器在线
              </span>
            )}
          </Link>
        </div>

        <nav aria-label="主导航" className="flex flex-1 flex-col gap-4 overflow-x-hidden overflow-y-auto px-2 py-3">
          {navGroups.map((group) => (
            <div key={group.label}>
              {!collapsed && (
                <div className="px-2.5 pb-1 text-[11px] font-semibold tracking-[0.04em] text-muted-subtle">
                  {group.label}
                </div>
              )}
              <div className="flex flex-col gap-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon
                  const active = isActive(item.to, item.exact)
                  return (
                    <Link
                      key={item.id}
                      to={item.to as '/'}
                      title={item.id === 'connections' ? `${item.label} · ${RAW_SESSION_HINT}` : item.label}
                      className={cn(
                        'group/nav relative flex h-9 items-center whitespace-nowrap rounded-[6px] text-[13px] no-underline transition-colors hover:no-underline',
                        collapsed ? 'mx-auto w-11 justify-center px-0' : 'justify-between gap-2 px-2.5',
                        active
                          ? 'bg-primary-soft font-semibold text-primary-ink'
                          : 'font-medium text-muted-foreground hover:bg-accent hover:text-foreground',
                      )}
                    >
                      {active && (
                        <span className="absolute bottom-1.5 left-0 top-1.5 w-[3px] rounded-r-[3px] bg-primary" />
                      )}
                      <span className="inline-flex min-w-0 items-center gap-2.5">
                        <Icon className="size-4 shrink-0" />
                        {!collapsed && <span className="truncate">{item.label}</span>}
                      </span>
                      {!collapsed && item.count !== undefined && (
                        <span
                          className={cn(
                            'tabular-mono rounded-full border px-1.5 py-0.5 text-[11px] leading-none',
                            item.danger
                              ? 'border-destructive-border bg-destructive text-white font-semibold'
                              : item.warn
                                ? 'border-warning-border bg-warning-soft text-warning'
                                : active
                                  ? 'border-primary-border bg-card text-primary-ink'
                                  : 'border-border bg-muted text-muted-foreground',
                          )}
                        >
                          {item.count}
                        </span>
                      )}
                      {collapsed && (
                        <span className="pointer-events-none invisible fixed left-[72px] z-50 whitespace-nowrap rounded-[6px] bg-foreground px-2.5 py-1 text-[12px] font-medium text-card opacity-0 shadow-[var(--shadow-popover)] transition-opacity group-hover/nav:visible group-hover/nav:opacity-100">
                          {item.label}
                        </span>
                      )}
                    </Link>
                  )
                })}
              </div>
            </div>
          ))}
        </nav>

        <div ref={userMenuRef} className="relative border-t border-border p-2">
          {collapsed && (
            <Button
              variant="ghost"
              size="icon-sm"
              onClick={toggleCollapsed}
              title="展开侧栏"
              aria-label="展开侧栏"
              className="mx-auto mb-1.5 flex w-11"
            >
              <PanelLeft />
            </Button>
          )}
          <button
            type="button"
            onClick={() => setUserMenuOpen((v) => !v)}
            aria-expanded={userMenuOpen}
            className={cn(
              'flex w-full items-center gap-2 rounded-[6px] border border-transparent p-1.5 transition-colors hover:border-border hover:bg-accent cursor-pointer',
              collapsed ? 'justify-center' : 'justify-between',
            )}
          >
            <span className="inline-flex min-w-0 items-center gap-2.5">
              <span className="inline-flex size-7 shrink-0 items-center justify-center rounded-[8px] border border-primary-border bg-primary-soft text-[12px] font-bold text-primary-ink uppercase">
                {user.username.slice(0, 1)}
              </span>
              {!collapsed && (
                <span className="min-w-0 text-left">
                  <span className="block truncate text-[13px] font-semibold leading-tight text-foreground">
                    {user.username}
                  </span>
                  <span className="tabular-mono block text-[11px] text-muted-foreground">
                    管理员{meta?.version ? ` · ${meta.version}` : ''}
                  </span>
                </span>
              )}
            </span>
            {!collapsed && <ChevronDown className="size-3.5 shrink-0 text-muted-foreground" />}
          </button>

          {userMenuOpen && (
            <div
              className={cn(
                'absolute z-50 w-[216px] rounded-[10px] border border-border bg-popover p-1.5 shadow-[var(--shadow-popover)]',
                collapsed ? 'bottom-2.5 left-[70px]' : 'bottom-14 left-2',
              )}
            >
              <div className="mb-1 border-b border-border px-2 pb-2 pt-1">
                <div className="mb-1.5 text-[11px] font-semibold text-muted-subtle">外观</div>
                <SegmentedControl
                  value={theme}
                  onChange={setTheme}
                  items={themeItems}
                  className="grid w-full grid-cols-3"
                />
              </div>
              <button
                type="button"
                onClick={() => {
                  setUserMenuOpen(false)
                  setPwdOpen(true)
                }}
                className="flex w-full items-center gap-2 whitespace-nowrap rounded-[6px] px-2 py-1.5 text-left text-[13px] text-foreground-secondary hover:bg-accent hover:text-foreground cursor-pointer"
              >
                <KeyRound className="size-4 shrink-0" />
                <span>修改密码</span>
              </button>
              <button
                type="button"
                onClick={() => void handleLogout()}
                className="flex w-full items-center gap-2 whitespace-nowrap rounded-[6px] px-2 py-1.5 text-left text-[13px] text-destructive hover:bg-destructive-soft cursor-pointer"
              >
                <LogOut className="size-4 shrink-0" />
                <span>退出登录</span>
              </button>
            </div>
          )}
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-12 items-center justify-between gap-3 border-b border-border bg-card/90 px-4 backdrop-blur md:px-6">
          <div className="flex min-w-0 items-center gap-1.5 truncate whitespace-nowrap text-[13px] text-muted-foreground">
            <span>{breadcrumb.group}</span>
            <span aria-hidden="true" className="text-border-strong">/</span>
            {breadcrumb.detail && breadcrumb.parentTo ? (
              <>
                <Link to={breadcrumb.parentTo as '/'} className="text-primary-ink hover:underline">
                  {breadcrumb.page}
                </Link>
                <span aria-hidden="true" className="text-border-strong">/</span>
                <strong className="truncate font-semibold text-foreground">{breadcrumb.detail}</strong>
              </>
            ) : (
              <strong className="font-semibold text-foreground">{breadcrumb.page}</strong>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {showUpdateDot && sysUpdate && (
              <button
                type="button"
                onClick={() => setUpdateOpen(true)}
                aria-label={`主控新版本 v${sysUpdate.latest_version}`}
                title={`发现主控新版本 v${sysUpdate.latest_version}`}
                className="inline-flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-[6px] border border-border bg-card px-2.5 text-[12px] font-medium text-foreground transition-colors hover:border-border-strong hover:bg-accent cursor-pointer"
              >
                <span className="size-2 shrink-0 rounded-full bg-primary" />
                <span className="hidden sm:inline tabular-mono">v{sysUpdate.latest_version}</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              aria-label="快速跳转"
              className="inline-flex h-8 shrink-0 items-center gap-2 whitespace-nowrap rounded-[6px] border border-border bg-muted px-2.5 text-[13px] text-muted-foreground transition-colors hover:border-border-strong hover:bg-accent hover:text-foreground cursor-pointer"
            >
              <Search className="size-3.5 shrink-0" />
              <span className="hidden sm:inline">快速跳转…</span>
              <span className="tabular-mono hidden rounded-[4px] border border-border-strong bg-card px-1.5 py-0.5 text-[11px] leading-none text-muted-foreground sm:inline">
                ⌘K
              </span>
            </button>
          </div>
        </header>

        <main
          className={cn(
            'mx-auto w-full flex-1 px-3.5 pb-24 pt-4 md:px-6 md:pb-14 md:pt-6',
            pathname === '/' || pathname === '' || pathname.startsWith('/topology')
              ? 'max-w-[1920px]'
              : 'max-w-[1280px]',
          )}
        >
          {children}
        </main>
      </div>

      {/* Mobile Bottom Navigation (<768px) */}
      <nav
        aria-label="底部导航"
        className="fixed inset-x-0 bottom-0 z-40 grid grid-cols-5 border-t border-border bg-card px-1 pb-[calc(6px+env(safe-area-inset-bottom))] pt-1.5 md:hidden"
      >
        {[
          { to: '/', label: '概览', icon: LayoutGrid, exact: true },
          { to: '/nodes', label: '服务器', icon: Server },
          { to: '/users', label: '用户', icon: Users },
          { to: '/inbounds', label: '入站', icon: Inbox },
        ].map((item) => {
          const Icon = item.icon
          const active = isActive(item.to, item.exact)
          return (
            <Link
              key={item.to}
              to={item.to as '/'}
              className={cn(
                'flex flex-col items-center gap-0.5 whitespace-nowrap py-1 text-[11px] no-underline',
                active ? 'font-semibold text-primary-ink' : 'font-medium text-muted-foreground',
              )}
            >
              <Icon className="size-[18px] shrink-0" />
              <span>{item.label}</span>
            </Link>
          )
        })}
        <button
          type="button"
          onClick={() => setMoreOpen(true)}
          className="flex flex-col items-center gap-0.5 whitespace-nowrap py-1 text-[11px] font-medium text-muted-foreground cursor-pointer"
        >
          <MoreHorizontal className="size-[18px] shrink-0" />
          <span>更多</span>
        </button>
      </nav>

      {/* Mobile More Sheet */}
      <Dialog open={moreOpen} onOpenChange={setMoreOpen} title="更多页面与账户">
        <div className="flex flex-col gap-2">
          {[
            { to: '/plans', label: '套餐管理', icon: Package },
            { to: '/sub-nodes', label: '订阅节点', icon: ListTree },
            { to: '/forwards', label: '端口转发', icon: ArrowLeftRight },
            { to: '/certificates', label: '证书管理', icon: ShieldCheck },
            { to: '/routing', label: '出站与分流', icon: GitBranch },
            { to: '/access-rules', label: '访问规则', icon: ShieldBan },
            { to: '/probes', label: '线路质量', icon: Gauge },
            { to: '/topology', label: '网络拓扑', icon: Network },
            { to: '/traffic', label: '流量明细', icon: Activity },
            { to: '/connections', label: '实时连接', icon: GitFork },
            { to: '/logs', label: '日志中心', icon: FileText },
            { to: '/history', label: '变更历史', icon: History },
            { to: '/settings', label: '系统设置', icon: Settings },
          ].map((item) => {
            const Icon = item.icon
            return (
              <Link
                key={item.to}
                to={item.to as '/'}
                onClick={() => setMoreOpen(false)}
                className="inline-flex h-9 items-center gap-2.5 rounded-[6px] border border-border-strong bg-card px-3 text-[13px] font-medium text-foreground no-underline hover:bg-accent"
              >
                <Icon className="size-4 shrink-0 text-muted-foreground" />
                <span>{item.label}</span>
              </Link>
            )
          })}

          <div className="mt-1 border-t border-border pt-3">
            <div className="mb-1.5 text-[12px] text-muted-foreground">外观模式</div>
            <SegmentedControl
              value={theme}
              onChange={setTheme}
              items={[
                { value: 'light', label: '亮色' },
                { value: 'dark', label: '暗色' },
                { value: 'system', label: '跟随系统' },
              ]}
              className="grid w-full grid-cols-3"
            />
          </div>

          <Button
            variant="outline"
            className="mt-1 justify-start"
            onClick={() => {
              setMoreOpen(false)
              setPwdOpen(true)
            }}
          >
            <KeyRound />
            修改密码
          </Button>
          <Button variant="destructive-outline" className="justify-start" onClick={() => void handleLogout()}>
            <LogOut />
            退出登录
          </Button>
        </div>
      </Dialog>

      <CommandPalette open={cmdOpen} onOpenChange={setCmdOpen} />
      <ChangePasswordDialog open={pwdOpen} onOpenChange={setPwdOpen} />
      <UpdateNoticeDialog open={updateOpen} onOpenChange={setUpdateOpen} status={sysUpdate} />
      <UnsavedNavigationBlocker />
    </div>
  )
}
