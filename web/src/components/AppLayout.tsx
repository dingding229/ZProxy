import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link, useNavigate, useRouterState } from '@tanstack/react-router'
import { useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  ChevronDown,
  KeyRound,
  LogOut,
  Menu,
  Monitor,
  Moon,
  ScrollText,
  Server,
  Sun,
  User,
  X,
} from 'lucide-react'
import { toast } from 'sonner'
import { api, type AdminUser } from '@/lib/api'
import { useTheme, type Theme } from '@/lib/theme'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { ChangePasswordDialog } from '@/components/ChangePasswordDialog'

interface AppLayoutProps {
  user: AdminUser
  children: ReactNode
}

const NAV_ITEMS = [
  { to: '/', label: '概览', icon: Activity, exact: true },
  { to: '/nodes', label: '节点', icon: Server, exact: false },
  { to: '/audit', label: '审计日志', icon: ScrollText, exact: false },
] as const

const THEME_CYCLE: Theme[] = ['system', 'light', 'dark']
const THEME_LABEL: Record<Theme, string> = {
  system: '跟随系统',
  light: '亮色模式',
  dark: '暗色模式',
}

export function AppLayout({ user, children }: AppLayoutProps) {
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [userMenuOpen, setUserMenuOpen] = useState(false)
  const [pwdOpen, setPwdOpen] = useState(false)
  const menuRef = useRef<HTMLDivElement>(null)
  const pathname = useRouterState({ select: (s) => s.location.pathname })
  const navigate = useNavigate()
  const qc = useQueryClient()
  const { theme, setTheme } = useTheme()

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setUserMenuOpen(false)
      }
    }
    document.addEventListener('mousedown', onDocClick)
    return () => document.removeEventListener('mousedown', onDocClick)
  }, [])

  const cycleTheme = () => {
    const idx = THEME_CYCLE.indexOf(theme)
    setTheme(THEME_CYCLE[(idx + 1) % THEME_CYCLE.length])
  }

  const handleLogout = async () => {
    setUserMenuOpen(false)
    try {
      await api.logout()
    } catch {
      // ignore
    }
    qc.clear()
    toast.success('已退出登录')
    void navigate({ to: '/login', replace: true })
  }

  const isActive = (to: string, exact: boolean) => {
    if (exact) return pathname === '/' || pathname === ''
    return pathname === to || pathname.startsWith(`${to}/`)
  }

  const renderNav = (onNavigate?: () => void) => (
    <nav className="flex flex-col gap-1 p-3">
      {NAV_ITEMS.map(({ to, label, icon: Icon, exact }) => {
        const active = isActive(to, exact)
        return (
          <Link
            key={to}
            to={to}
            onClick={onNavigate}
            className={cn(
              'flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors',
              active
                ? 'bg-primary text-primary-foreground'
                : 'text-muted-foreground hover:bg-accent hover:text-foreground',
            )}
          >
            <Icon className="h-4 w-4 shrink-0" />
            <span>{label}</span>
          </Link>
        )
      })}
    </nav>
  )

  return (
    <div className="min-h-screen flex bg-background text-foreground">
      {/* 桌面端左侧导航 */}
      <aside className="hidden md:flex md:w-56 md:flex-col md:border-r bg-card/50 shrink-0">
        <div className="h-14 flex items-center gap-2 border-b px-4 font-semibold tracking-tight">
          <Server className="h-5 w-5 text-primary" />
          <span>ZProxy</span>
        </div>
        {renderNav()}
      </aside>

      {/* 移动端侧栏抽屉 */}
      {drawerOpen && (
        <div className="fixed inset-0 z-50 flex md:hidden">
          <div
            className="fixed inset-0 bg-black/50"
            onClick={() => setDrawerOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 flex w-64 max-w-[80vw] flex-col bg-background border-r shadow-lg">
            <div className="h-14 flex items-center justify-between border-b px-4 font-semibold">
              <div className="flex items-center gap-2">
                <Server className="h-5 w-5 text-primary" />
                <span>ZProxy</span>
              </div>
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                className="rounded-md p-1 text-muted-foreground hover:bg-accent cursor-pointer"
                aria-label="关闭导航"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            {renderNav(() => setDrawerOpen(false))}
          </aside>
        </div>
      )}

      {/* 右侧主区域 */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 h-14 border-b bg-background/95 backdrop-blur flex items-center justify-between px-4 gap-2">
          <div className="flex items-center gap-2">
            <Button
              variant="ghost"
              size="icon"
              className="md:hidden"
              onClick={() => setDrawerOpen(true)}
              aria-label="打开导航"
            >
              <Menu className="h-5 w-5" />
            </Button>
            <span className="font-semibold md:hidden">ZProxy</span>
          </div>

          <div className="flex items-center gap-2">
            <Button
              variant="ghost"
              size="sm"
              onClick={cycleTheme}
              title={`当前主题：${THEME_LABEL[theme]}，点击切换`}
              aria-label={`切换主题（当前：${THEME_LABEL[theme]}）`}
            >
              {theme === 'light' && <Sun className="h-4 w-4" />}
              {theme === 'dark' && <Moon className="h-4 w-4" />}
              {theme === 'system' && <Monitor className="h-4 w-4" />}
              <span className="hidden sm:inline text-xs">{THEME_LABEL[theme]}</span>
            </Button>

            <div className="relative" ref={menuRef}>
              <Button
                variant="outline"
                size="sm"
                onClick={() => setUserMenuOpen((v) => !v)}
                aria-expanded={userMenuOpen}
                aria-haspopup="menu"
              >
                <User className="h-4 w-4" />
                <span>{user.username}</span>
                <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
              </Button>
              {userMenuOpen && (
                <div
                  role="menu"
                  className="absolute right-0 mt-1.5 w-44 rounded-lg border bg-popover p-1 text-popover-foreground shadow-md z-50"
                >
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setUserMenuOpen(false)
                      setPwdOpen(true)
                    }}
                    className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-sm hover:bg-accent cursor-pointer"
                  >
                    <KeyRound className="h-4 w-4" />
                    <span>修改密码</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => void handleLogout()}
                    className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-sm text-destructive hover:bg-accent cursor-pointer"
                  >
                    <LogOut className="h-4 w-4" />
                    <span>退出登录</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 md:p-6 max-w-7xl w-full mx-auto">{children}</main>
      </div>

      <ChangePasswordDialog open={pwdOpen} onOpenChange={setPwdOpen} />
    </div>
  )
}
