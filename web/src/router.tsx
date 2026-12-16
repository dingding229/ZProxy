import { Suspense, lazy, useEffect } from 'react'
import {
  Outlet,
  createRootRoute,
  createRoute,
  createRouter,
  useNavigate,
  useRouterState,
} from '@tanstack/react-router'
import { useQueryClient } from '@tanstack/react-query'
import {
  ApiError,
  detectCustomAdminSegment,
  getAdminBasePath,
  getInjectedAppMeta,
  setUnauthorizedHandler,
} from '@/api/http'
import { useMe } from '@/api/auth'
import { usePortalConfig } from '@/api/portal'
import { bypassUnsavedGuard } from '@/lib/useDirtyForm'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'

const AppLayout = lazy(() =>
  import('@/components/AppLayout').then((m) => ({ default: m.AppLayout })),
)
const LoginPage = lazy(() =>
  import('@/pages/LoginPage').then((m) => ({ default: m.LoginPage })),
)

const DashboardPage = lazy(() =>
  import('@/pages/DashboardPage').then((m) => ({ default: m.DashboardPage })),
)
const NodesPage = lazy(() =>
  import('@/pages/NodesPage').then((m) => ({ default: m.NodesPage })),
)
const NodeDetailPage = lazy(() =>
  import('@/pages/NodeDetailPage').then((m) => ({ default: m.NodeDetailPage })),
)
const AuditLogsPage = lazy(() =>
  import('@/pages/AuditLogsPage').then((m) => ({ default: m.AuditLogsPage })),
)
const UsersPage = lazy(() =>
  import('@/pages/UsersPage').then((m) => ({ default: m.UsersPage })),
)
const UserDetailPage = lazy(() =>
  import('@/pages/UserDetailPage').then((m) => ({ default: m.UserDetailPage })),
)
const SettingsPage = lazy(() =>
  import('@/pages/SettingsPage').then((m) => ({ default: m.SettingsPage })),
)
const InboundsPage = lazy(() =>
  import('@/pages/InboundsPage').then((m) => ({ default: m.InboundsPage })),
)
const InboundDetailPage = lazy(() =>
  import('@/pages/InboundDetailPage').then((m) => ({ default: m.InboundDetailPage })),
)
const ForwardsPage = lazy(() =>
  import('@/pages/ForwardsPage').then((m) => ({ default: m.ForwardsPage })),
)
const ForwardDetailPage = lazy(() =>
  import('@/pages/ForwardDetailPage').then((m) => ({ default: m.ForwardDetailPage })),
)
const TrafficPage = lazy(() =>
  import('@/pages/TrafficPage').then((m) => ({ default: m.TrafficPage })),
)
const ConnectionsPage = lazy(() =>
  import('@/pages/ConnectionsPage').then((m) => ({ default: m.ConnectionsPage })),
)
const ProbeMatrixPage = lazy(() =>
  import('@/pages/ProbeMatrixPage').then((m) => ({ default: m.ProbeMatrixPage })),
)
const TopologyPage = lazy(() =>
  import('@/pages/TopologyPage').then((m) => ({ default: m.TopologyPage })),
)
const CertificatesPage = lazy(() =>
  import('@/pages/CertificatesPage').then((m) => ({ default: m.CertificatesPage })),
)
const CertificateDetailPage = lazy(() =>
  import('@/pages/CertificateDetailPage').then((m) => ({ default: m.CertificateDetailPage })),
)
const RoutingPage = lazy(() =>
  import('@/pages/RoutingPage').then((m) => ({ default: m.RoutingPage })),
)
const AccessRulesPage = lazy(() =>
  import('@/pages/AccessRulesPage').then((m) => ({ default: m.AccessRulesPage })),
)
const PlansPage = lazy(() =>
  import('@/pages/PlansPage').then((m) => ({ default: m.PlansPage })),
)
const SubNodesPage = lazy(() =>
  import('@/pages/SubNodesPage').then((m) => ({ default: m.SubNodesPage })),
)
const ConfigHistoryPage = lazy(() =>
  import('@/pages/ConfigHistoryPage').then((m) => ({ default: m.ConfigHistoryPage })),
)
const PortalPage = lazy(() =>
  import('@/pages/portal/PortalPage').then((m) => ({ default: m.PortalPage })),
)

function PageLoadingFallback() {
  return (
    <div className="flex flex-col gap-5" aria-busy="true" aria-label="页面加载中">
      <div className="flex items-end justify-between gap-4">
        <div className="flex flex-col gap-2">
          <Skeleton className="h-7 w-40" />
          <Skeleton className="h-4 w-64" />
        </div>
        <Skeleton className="h-9 w-24" />
      </div>
      <div className="grid grid-cols-2 gap-3 md:gap-4 lg:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <Skeleton key={i} className="h-24 w-full" />
        ))}
      </div>
      <Skeleton className="h-64 w-full" />
    </div>
  )
}

function RootComponent() {
  const navigate = useNavigate()
  const qc = useQueryClient()
  const appMeta = getInjectedAppMeta()
  const isInjectedPortal = appMeta?.app === 'portal'

  useEffect(() => {
    if (isInjectedPortal) return
    setUnauthorizedHandler(() => {
      qc.removeQueries({ queryKey: ['auth', 'me'] })
      const curPath = router.state.location.pathname
      if (!curPath.endsWith('/login') && !curPath.startsWith('/portal')) {
        bypassUnsavedGuard()
        void navigate({ to: '/login', replace: true })
      }
    })
    return () => setUnauthorizedHandler(null)
  }, [isInjectedPortal, navigate, qc])

  if (isInjectedPortal) {
    return (
      <Suspense fallback={<PageLoadingFallback />}>
        <PortalPage />
      </Suspense>
    )
  }

  return <Outlet />
}

function NotFoundView() {
  return <div className="py-12 text-center text-[13px] text-muted-foreground">页面不存在</div>
}

function isCustomPortalSegment(customSeg: string, portalPath?: string): boolean {
  if (!customSeg || !portalPath) return false
  const norm = portalPath.trim().replace(/\/+$/, '')
  return Boolean(norm) && norm !== '/' && customSeg.toLowerCase() === norm.toLowerCase()
}

function LoginRouteComponent() {
  const appMeta = getInjectedAppMeta()
  const customSeg = detectCustomAdminSegment()
  const hasCustomPrefix = Boolean(customSeg)
  const portalCfgQ = usePortalConfig(appMeta?.app !== 'admin')

  if (appMeta?.app === 'admin') {
    return (
      <Suspense fallback={<PageLoadingFallback />}>
        <LoginPage />
      </Suspense>
    )
  }

  if (portalCfgQ.isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center text-[13px] text-muted-foreground">
        正在加载…
      </div>
    )
  }

  if (hasCustomPrefix && isCustomPortalSegment(customSeg, portalCfgQ.data?.portal_path)) {
    return (
      <Suspense fallback={<PageLoadingFallback />}>
        <PortalPage />
      </Suspense>
    )
  }

  if (!hasCustomPrefix && portalCfgQ.data?.admin_path_custom === true) {
    return <NotFoundView />
  }

  return (
    <Suspense fallback={<PageLoadingFallback />}>
      <LoginPage />
    </Suspense>
  )
}

function AuthenticatedShell() {
  const navigate = useNavigate()
  const pathname = useRouterState({ select: (s) => s.location.pathname })
  const appMeta = getInjectedAppMeta()
  const isInjectedAdmin = appMeta?.app === 'admin'
  const customSeg = detectCustomAdminSegment()
  const hasCustomPrefix = Boolean(customSeg)
  const isRootPath = pathname === '/' || pathname === ''
  const portalCfgQ = usePortalConfig(!isInjectedAdmin)
  const isCustomPortal =
    !isInjectedAdmin &&
    hasCustomPrefix &&
    isCustomPortalSegment(customSeg, portalCfgQ.data?.portal_path)
  const isCustomAdminHidden =
    !isInjectedAdmin && !hasCustomPrefix && portalCfgQ.data?.admin_path_custom === true
  const renderRootPortal = isCustomAdminHidden && isRootPath
  const renderHiddenNotFound = isCustomAdminHidden && !isRootPath
  const waitingPortalCfg = !isInjectedAdmin && portalCfgQ.isLoading
  const meQuery = useMe(true, !isCustomPortal && !isCustomAdminHidden && !waitingPortalCfg)

  const isMeUnauthorized =
    meQuery.isError && meQuery.error instanceof ApiError && meQuery.error.status === 401

  useEffect(() => {
    if (!isCustomPortal && !isCustomAdminHidden && isMeUnauthorized) {
      bypassUnsavedGuard()
      void navigate({ to: '/login', replace: true })
    }
  }, [isCustomPortal, isCustomAdminHidden, isMeUnauthorized, navigate])

  if (waitingPortalCfg) {
    return (
      <div className="flex min-h-screen items-center justify-center text-[13px] text-muted-foreground">
        正在加载…
      </div>
    )
  }

  if (isCustomPortal || renderRootPortal) {
    return (
      <Suspense fallback={<PageLoadingFallback />}>
        <PortalPage />
      </Suspense>
    )
  }

  if (renderHiddenNotFound) {
    return <NotFoundView />
  }

  if (meQuery.isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center text-[13px] text-muted-foreground">
        正在验证登录状态…
      </div>
    )
  }

  if (meQuery.isError && !isMeUnauthorized) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-6">
        <div className="w-full max-w-[440px]">
          <ErrorState
            title="无法连接主控"
            message={
              meQuery.error instanceof Error
                ? meQuery.error.message
                : '网络异常或主控服务暂时不可用，请稍后重试'
            }
            onRetry={() => void meQuery.refetch()}
          />
        </div>
      </div>
    )
  }

  if (!meQuery.data) {
    return null
  }

  return (
    <Suspense fallback={<PageLoadingFallback />}>
      <AppLayout user={meQuery.data}>
        <Suspense fallback={<PageLoadingFallback />}>
          <Outlet />
        </Suspense>
      </AppLayout>
    </Suspense>
  )
}

const rootRoute = createRootRoute({ component: RootComponent })

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/login',
  component: LoginRouteComponent,
})

const portalRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/portal',
  component: () => (
    <Suspense fallback={<PageLoadingFallback />}>
      <PortalPage />
    </Suspense>
  ),
})

const portalLoginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/portal/login',
  component: () => (
    <Suspense fallback={<PageLoadingFallback />}>
      <PortalPage />
    </Suspense>
  ),
})

const appRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: 'app',
  component: AuthenticatedShell,
})

const overviewRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/',
  component: DashboardPage,
})

const nodesRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/nodes',
  component: NodesPage,
})

const nodeDetailRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/nodes/$nodeId',
  validateSearch: (
    search: Record<string, unknown>,
  ): {
    probe_target?: number
    tab?: 'overview' | 'inbounds' | 'logs' | 'settings' | 'history'
  } => {
    const out: {
      probe_target?: number
      tab?: 'overview' | 'inbounds' | 'logs' | 'settings' | 'history'
    } = {}
    const raw = Number(search.probe_target)
    if (Number.isInteger(raw) && raw > 0) {
      out.probe_target = raw
    }
    if (
      search.tab === 'overview' ||
      search.tab === 'inbounds' ||
      search.tab === 'logs' ||
      search.tab === 'settings' ||
      search.tab === 'history'
    ) {
      out.tab = search.tab
    }
    return out
  },
  component: function NodeDetailRouteComponent() {
    const { nodeId } = nodeDetailRoute.useParams()
    const { probe_target } = nodeDetailRoute.useSearch()
    const id = Number(nodeId)
    if (!Number.isInteger(id) || id <= 0) {
      return <div className="py-12 text-center text-[13px] text-destructive">无效的服务器 ID</div>
    }
    return <NodeDetailPage key={id} nodeId={id} initialProbeTargetId={probe_target} />
  },
})

const logsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/logs',
  component: AuditLogsPage,
})

const auditRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/audit',
  component: AuditLogsPage,
})

const usersRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/users',
  component: UsersPage,
})

const userDetailRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/users/$userId',
  validateSearch: (
    search: Record<string, unknown>,
  ): { tab?: 'overview' | 'credentials' | 'limits' | 'access' } => {
    if (
      search.tab === 'overview' ||
      search.tab === 'credentials' ||
      search.tab === 'limits' ||
      search.tab === 'access'
    ) {
      return { tab: search.tab }
    }
    return {}
  },
  component: function UserDetailRouteComponent() {
    const { userId } = userDetailRoute.useParams()
    const id = Number(userId)
    if (!Number.isInteger(id) || id <= 0) {
      return <div className="py-12 text-center text-[13px] text-destructive">无效的用户 ID</div>
    }
    return <UserDetailPage key={id} userId={id} />
  },
})

const inboundsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/inbounds',
  component: InboundsPage,
})

const inboundDetailRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/inbounds/$inboundId',
  component: function InboundDetailRouteComponent() {
    const { inboundId } = inboundDetailRoute.useParams()
    const id = Number(inboundId)
    if (!Number.isInteger(id) || id <= 0) {
      return <div className="py-12 text-center text-[13px] text-destructive">无效的入站 ID</div>
    }
    return <InboundDetailPage key={id} inboundId={id} />
  },
})

const forwardsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/forwards',
  component: ForwardsPage,
})

const forwardDetailRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/forwards/$forwardId',
  component: function ForwardDetailRouteComponent() {
    const { forwardId } = forwardDetailRoute.useParams()
    const id = Number(forwardId)
    if (!Number.isInteger(id) || id <= 0) {
      return <div className="py-12 text-center text-[13px] text-destructive">无效的转发 ID</div>
    }
    return <ForwardDetailPage key={id} forwardId={id} />
  },
})

const trafficRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/traffic',
  component: TrafficPage,
})

const connectionsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/connections',
  component: ConnectionsPage,
})

const probesRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/probes',
  component: ProbeMatrixPage,
})

const topologyRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/topology',
  component: TopologyPage,
})

const certificatesRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/certificates',
  validateSearch: (
    search: Record<string, unknown>,
  ): {
    tab?: 'certs' | 'dns' | 'acme'
    q?: string
    source?: 'acme' | 'upload' | 'selfsigned'
  } => {
    const out: {
      tab?: 'certs' | 'dns' | 'acme'
      q?: string
      source?: 'acme' | 'upload' | 'selfsigned'
    } = {}
    if (search.tab === 'certs' || search.tab === 'dns' || search.tab === 'acme') {
      out.tab = search.tab
    }
    if (typeof search.q === 'string' && search.q.trim() !== '') {
      out.q = search.q
    }
    if (search.source === 'acme' || search.source === 'upload' || search.source === 'selfsigned') {
      out.source = search.source
    }
    return out
  },
  component: CertificatesPage,
})

const certificateDetailRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/certificates/$certificateId',
  component: function CertificateDetailRouteComponent() {
    const { certificateId } = certificateDetailRoute.useParams()
    const id = Number(certificateId)
    if (!Number.isInteger(id) || id <= 0) {
      return <div className="py-12 text-center text-[13px] text-destructive">无效的证书 ID</div>
    }
    return <CertificateDetailPage certificateId={id} />
  },
})

const routingRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/routing',
  validateSearch: (
    search: Record<string, unknown>,
  ): {
    tab?: 'outbounds' | 'route-sets' | 'geodata' | 'history'
  } => {
    if (
      search.tab === 'outbounds' ||
      search.tab === 'route-sets' ||
      search.tab === 'geodata' ||
      search.tab === 'history'
    ) {
      return { tab: search.tab }
    }
    return {}
  },
  component: RoutingPage,
})

const accessRulesRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/access-rules',
  validateSearch: (
    search: Record<string, unknown>,
  ): {
    tab?: 'rules' | 'ip-blocks'
    sub?: 'node-blocks' | 'lists' | 'sub-bans' | 'kicked' | 'candidates' | 'settings'
    q?: string
    source?: 'manual' | 'auto'
    status?: 'active' | 'expired' | 'disabled'
    page?: number
  } => {
    const out: {
      tab?: 'rules' | 'ip-blocks'
      sub?: 'node-blocks' | 'lists' | 'sub-bans' | 'kicked' | 'candidates' | 'settings'
      q?: string
      source?: 'manual' | 'auto'
      status?: 'active' | 'expired' | 'disabled'
      page?: number
    } = {}
    if (search.tab === 'rules' || search.tab === 'ip-blocks') {
      out.tab = search.tab
    }
    if (
      search.sub === 'node-blocks' ||
      search.sub === 'lists' ||
      search.sub === 'sub-bans' ||
      search.sub === 'kicked' ||
      search.sub === 'candidates' ||
      search.sub === 'settings'
    ) {
      out.sub = search.sub
    }
    if (typeof search.q === 'string' && search.q.trim() !== '') {
      out.q = search.q
    }
    if (search.source === 'manual' || search.source === 'auto') {
      out.source = search.source
    }
    if (search.status === 'active' || search.status === 'expired' || search.status === 'disabled') {
      out.status = search.status
    }
    const rawPage = Number(search.page)
    if (Number.isInteger(rawPage) && rawPage > 1) {
      out.page = rawPage
    }
    return out
  },
  component: AccessRulesPage,
})

const plansRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/plans',
  component: PlansPage,
})

const subNodesRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/sub-nodes',
  component: SubNodesPage,
})

const settingsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/settings',
  validateSearch: (
    search: Record<string, unknown>,
  ): {
    tab?: 'basic' | 'subscription' | 'security' | 'alerts' | 'nodes' | 'backup'
  } => {
    if (
      search.tab === 'basic' ||
      search.tab === 'subscription' ||
      search.tab === 'security' ||
      search.tab === 'alerts' ||
      search.tab === 'nodes' ||
      search.tab === 'backup'
    ) {
      return { tab: search.tab }
    }
    return {}
  },
  component: SettingsPage,
})

const historyRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/history',
  component: ConfigHistoryPage,
})

const routeTree = rootRoute.addChildren([
  loginRoute,
  portalRoute,
  portalLoginRoute,
  appRoute.addChildren([
    overviewRoute,
    nodesRoute,
    nodeDetailRoute,
    logsRoute,
    auditRoute,
    usersRoute,
    userDetailRoute,
    inboundsRoute,
    inboundDetailRoute,
    forwardsRoute,
    forwardDetailRoute,
    trafficRoute,
    connectionsRoute,
    probesRoute,
    topologyRoute,
    certificatesRoute,
    certificateDetailRoute,
    routingRoute,
    accessRulesRoute,
    plansRoute,
    subNodesRoute,
    historyRoute,
    settingsRoute,
  ]),
])

export const router = createRouter({
  routeTree,
  basepath: getAdminBasePath(),
  defaultNotFoundComponent: () => (
    <div className="py-12 text-center text-[13px] text-muted-foreground">页面不存在</div>
  ),
})

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
