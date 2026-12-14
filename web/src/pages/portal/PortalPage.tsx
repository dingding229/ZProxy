import { Suspense, lazy, useCallback, useEffect, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { ApiError, setPortalUnauthorizedHandler } from '@/api/http'
import { portalKeys, usePortalLogout, usePortalMe, usePortalOnlineDevices } from '@/api/portal'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { PortalLoginPage } from '@/pages/portal/PortalLoginPage'
import { PortalLayout } from './PortalLayout'
import { PortalOverviewTab } from './PortalOverviewTab'
import { parsePortalTab, type PortalTab } from './portalUtils'

const PortalSecurityTab = lazy(() =>
  import('./PortalSecurityTab').then((m) => ({ default: m.PortalSecurityTab })),
)
const PortalSubscriptionTab = lazy(() =>
  import('./PortalSubscriptionTab').then((m) => ({ default: m.PortalSubscriptionTab })),
)
const PortalExtSourcesTab = lazy(() =>
  import('./PortalExtSourcesTab').then((m) => ({ default: m.PortalExtSourcesTab })),
)
const PortalUsageTab = lazy(() =>
  import('./PortalUsageTab').then((m) => ({ default: m.PortalUsageTab })),
)

function readTabFromLocation(): PortalTab {
  if (typeof window === 'undefined') return 'overview'
  const params = new URLSearchParams(window.location.search)
  return parsePortalTab(params.get('tab'))
}

export function PortalPage() {
  const qc = useQueryClient()
  const meQ = usePortalMe(true)
  const logoutMut = usePortalLogout()
  const [tab, setTab] = useState<PortalTab>(() => readTabFromLocation())

  const isLoggedIn = Boolean(meQ.data?.user)
  const devicesQ = usePortalOnlineDevices(isLoggedIn)

  useEffect(() => {
    const prevTitle = document.title
    document.title = '用户中心'
    return () => {
      document.title = prevTitle
    }
  }, [])

  useEffect(() => {
    setPortalUnauthorizedHandler(() => {
      const hadSession = Boolean(qc.getQueryData(portalKeys.me))
      qc.setQueryData(portalKeys.me, null)
      qc.removeQueries({
        queryKey: ['portal'],
        predicate: (q) => q.queryKey[1] !== 'config' && q.queryKey[1] !== 'me',
      })
      if (hadSession) {
        toast.error('登录状态已过期，请重新登录')
      }
    })
    return () => setPortalUnauthorizedHandler(null)
  }, [qc])

  useEffect(() => {
    const onPopState = () => setTab(readTabFromLocation())
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [])

  const handleTabChange = useCallback((next: PortalTab) => {
    setTab(next)
    if (typeof window === 'undefined') return
    const url = new URL(window.location.href)
    if (next === 'overview') {
      url.searchParams.delete('tab')
    } else {
      url.searchParams.set('tab', next)
    }
    const nextUrl = `${url.pathname}${url.search}${url.hash}`
    if (nextUrl !== `${window.location.pathname}${window.location.search}${window.location.hash}`) {
      window.history.pushState(null, '', nextUrl)
    }
  }, [])

  const handleLogout = async () => {
    try {
      await logoutMut.mutateAsync()
      toast.success('已退出登录')
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        toast.success('已退出登录')
        return
      }
      toast.error(err instanceof Error ? `退出登录失败：${err.message}` : '退出登录失败，请稍后重试')
    }
  }

  if (meQ.isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background text-[13px] text-muted-foreground">
        正在加载用户中心…
      </div>
    )
  }

  if (!meQ.data?.user) {
    const isUnauth = meQ.error instanceof ApiError && meQ.error.status === 401
    if (meQ.isError && !isUnauth) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-background p-6">
          <div className="w-full max-w-[440px]">
            <ErrorState
              title="加载失败"
              message={meQ.error instanceof Error ? meQ.error.message : '网络异常或服务暂时不可用，请稍后重试'}
              onRetry={() => void meQ.refetch()}
            />
          </div>
        </div>
      )
    }
    return <PortalLoginPage onSuccess={() => void meQ.refetch()} />
  }

  const user = meQ.data.user
  const onlineCount = devicesQ.data?.available ? devicesQ.data.devices.length : 0

  return (
    <PortalLayout
      user={user}
      activeTab={tab}
      onTabChange={handleTabChange}
      onlineDeviceCount={onlineCount}
      onLogout={() => void handleLogout()}
      loggingOut={logoutMut.isPending}
    >
      {tab === 'overview' && <PortalOverviewTab onNavigate={handleTabChange} />}
      {tab === 'subscription' && (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <PortalSubscriptionTab />
        </Suspense>
      )}
      {tab === 'ext-sources' && (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <PortalExtSourcesTab />
        </Suspense>
      )}
      {tab === 'usage' && (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <PortalUsageTab />
        </Suspense>
      )}
      {tab === 'security' && (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <PortalSecurityTab user={user} />
        </Suspense>
      )}
    </PortalLayout>
  )
}
