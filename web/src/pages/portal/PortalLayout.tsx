import { useEffect, useRef, useState, type ReactNode } from 'react'
import {
  Activity,
  ChevronDown,
  Download,
  KeyRound,
  Layers,
  LayoutGrid,
  LogOut,
  Moon,
  PanelLeft,
  ShieldCheck,
  Sun,
} from 'lucide-react'
import type { PortalUser } from '@/api/portal'
import { safeGetItem, safeSetItem } from '@/lib/storage'
import { useTheme, type Theme } from '@/lib/theme'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { SegmentedControl } from '@/components/ui/tabs'
import type { PortalTab } from './portalUtils'

const PORTAL_SIDEBAR_KEY = 'zproxy_portal_sidebar_collapsed'

interface PortalNavItem {
  id: PortalTab
  label: string
  mobileLabel: string
  icon: typeof LayoutGrid
  badge?: number
}

export function PortalLayout({
  user,
  activeTab,
  onTabChange,
  onlineDeviceCount,
  onLogout,
  loggingOut,
  children,
}: {
  user: PortalUser
  activeTab: PortalTab
  onTabChange: (tab: PortalTab) => void
  onlineDeviceCount?: number
  onLogout: () => void
  loggingOut?: boolean
  children: ReactNode
}) {
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false
    const saved = safeGetItem(PORTAL_SIDEBAR_KEY)
    if (saved !== null) return saved === '1'
    return window.innerWidth >= 768 && window.innerWidth < 1024
  })
  const [userMenuOpen, setUserMenuOpen] = useState(false)
  const userMenuRef = useRef<HTMLDivElement>(null)
  const { theme, resolved, setTheme } = useTheme()

  const toggleCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev
      safeSetItem(PORTAL_SIDEBAR_KEY, next ? '1' : '0')
      return next
    })
  }

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (userMenuRef.current && !userMenuRef.current.contains(e.target as Node)) {
        setUserMenuOpen(false)
      }
    }
    document.addEventListener('mousedown', onDocClick)
    return () => document.removeEventListener('mousedown', onDocClick)
  }, [])

  const navItems: PortalNavItem[] = [
    { id: 'overview', label: '概览', mobileLabel: '概览', icon: LayoutGrid },
    { id: 'subscription', label: '订阅', mobileLabel: '订阅', icon: Download },
    { id: 'ext-sources', label: '外部订阅', mobileLabel: '外部', icon: Layers },
    {
      id: 'usage',
      label: '用量与设备',
      mobileLabel: '用量',
      icon: Activity,
      badge: onlineDeviceCount && onlineDeviceCount > 0 ? onlineDeviceCount : undefined,
    },
    { id: 'security', label: '账号安全', mobileLabel: '安全', icon: ShieldCheck },
  ]

  const currentNav = navItems.find((item) => item.id === activeTab) ?? navItems[0]

  const themeItems: Array<{ value: Theme; label: string }> = [
    { value: 'light', label: '亮色' },
    { value: 'dark', label: '暗色' },
    { value: 'system', label: '系统' },
  ]

  return (
    <div className="flex min-h-screen bg-background text-foreground">
      {/* Desktop & Tablet Left Sidebar (matches AppLayout) */}
      <aside
        aria-label="用户中心侧栏"
        className={cn(
          'sticky top-0 z-40 hidden h-screen shrink-0 flex-col border-r border-border bg-card transition-[width] duration-150 md:flex',
          collapsed ? 'w-[64px]' : 'w-[232px]',
        )}
      >
        <div
          className={cn(
            'flex flex-col gap-2 border-b border-border',
            collapsed ? 'items-center px-2.5 py-3' : 'px-3 py-3',
          )}
        >
          <div
            className={cn(
              'flex min-h-[28px] w-full items-center gap-2',
              collapsed ? 'justify-center' : 'justify-between',
            )}
          >
            <button
              type="button"
              onClick={() => onTabChange('overview')}
              className="inline-flex min-w-0 items-center gap-2.5 text-[15px] font-bold tracking-[-0.02em] text-foreground cursor-pointer"
            >
              <span className="inline-flex size-7 shrink-0 items-center justify-center rounded-[8px] bg-primary text-primary-foreground">
                <KeyRound className="size-3.5" />
              </span>
              {!collapsed && <span className="truncate">用户中心</span>}
            </button>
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
        </div>

        <nav aria-label="用户中心导航" className="flex flex-1 flex-col gap-1 overflow-x-hidden overflow-y-auto px-2 py-3">
          {!collapsed && (
            <div className="px-2.5 pb-1 text-[11px] font-semibold tracking-[0.04em] text-muted-subtle">
              我的服务
            </div>
          )}
          <div className="flex flex-col gap-0.5">
            {navItems.map((item) => {
              const Icon = item.icon
              const active = item.id === activeTab
              return (
                <button
                  key={item.id}
                  type="button"
                  title={item.label}
                  aria-current={active ? 'page' : undefined}
                  onClick={() => onTabChange(item.id)}
                  className={cn(
                    'group/nav relative flex h-9 items-center whitespace-nowrap rounded-[6px] text-[13px] transition-colors cursor-pointer',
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
                  {!collapsed && item.badge !== undefined && (
                    <span
                      className={cn(
                        'tabular-mono rounded-full border px-1.5 py-0.5 text-[11px] leading-none',
                        active
                          ? 'border-primary-border bg-card text-primary-ink'
                          : 'border-border bg-muted text-muted-foreground',
                      )}
                    >
                      {item.badge}
                    </span>
                  )}
                  {collapsed && (
                    <span className="pointer-events-none invisible fixed left-[72px] z-50 whitespace-nowrap rounded-[6px] bg-foreground px-2.5 py-1 text-[12px] font-medium text-card opacity-0 shadow-[var(--shadow-popover)] transition-opacity group-hover/nav:visible group-hover/nav:opacity-100">
                      {item.label}
                    </span>
                  )}
                </button>
              )
            })}
          </div>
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
                {user.name.slice(0, 1)}
              </span>
              {!collapsed && (
                <span className="min-w-0 text-left">
                  <span className="block truncate text-[13px] font-semibold leading-tight text-foreground">
                    {user.name}
                  </span>
                  <span className="block text-[11px] text-muted-foreground">普通用户</span>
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
                disabled={loggingOut}
                onClick={() => {
                  setUserMenuOpen(false)
                  onLogout()
                }}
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
            <span>用户中心</span>
            <span aria-hidden="true" className="text-border-strong">/</span>
            <strong className="font-semibold text-foreground">{currentNav.label}</strong>
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
            <Button
              variant="ghost"
              size="icon-sm"
              onClick={() => setTheme(resolved === 'dark' ? 'light' : 'dark')}
              title={resolved === 'dark' ? '切换浅色' : '切换深色'}
              aria-label="切换明暗"
            >
              {resolved === 'dark' ? <Sun /> : <Moon />}
            </Button>
            <Button
              variant="ghost"
              size="sm"
              disabled={loggingOut}
              onClick={onLogout}
              aria-label="退出登录"
            >
              <LogOut className="size-3.5" />
              <span className="hidden sm:inline">退出</span>
            </Button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1080px] flex-1 px-3.5 pb-24 pt-4 md:px-6 md:pb-14 md:pt-6">
          {children}
        </main>
      </div>

      {/* Mobile Bottom Navigation (<768px, matches AppLayout style) */}
      <nav
        aria-label="底部导航"
        className="fixed inset-x-0 bottom-0 z-40 grid grid-cols-4 border-t border-border bg-card px-1 pb-[calc(6px+env(safe-area-inset-bottom))] pt-1.5 md:hidden"
      >
        {navItems.map((item) => {
          const Icon = item.icon
          const active = item.id === activeTab
          return (
            <button
              key={item.id}
              type="button"
              aria-current={active ? 'page' : undefined}
              onClick={() => onTabChange(item.id)}
              className={cn(
                'flex flex-col items-center gap-0.5 whitespace-nowrap py-1 text-[11px] cursor-pointer',
                active ? 'font-semibold text-primary-ink' : 'font-medium text-muted-foreground',
              )}
            >
              <Icon className="size-[18px] shrink-0" />
              <span>{item.mobileLabel}</span>
            </button>
          )
        })}
      </nav>
    </div>
  )
}
