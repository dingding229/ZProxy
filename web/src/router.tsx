import { useEffect } from 'react'
import {
  Outlet,
  createRootRoute,
  createRoute,
  createRouter,
  useNavigate,
  useRouterState,
} from '@tanstack/react-router'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api, getBasePath, setUnauthorizedHandler } from '@/lib/api'
import { AppLayout } from '@/components/AppLayout'
import { LoginPage } from '@/pages/LoginPage'
import { NodesPage } from '@/pages/NodesPage'
import { NodeDetailPage } from '@/pages/NodeDetailPage'
import { AuditLogsPage } from '@/pages/AuditLogsPage'

function RootComponent() {
  const navigate = useNavigate()
  const qc = useQueryClient()
  const pathname = useRouterState({ select: (s) => s.location.pathname })

  useEffect(() => {
    setUnauthorizedHandler(() => {
      qc.removeQueries({ queryKey: ['auth', 'me'] })
      if (!pathname.endsWith('/login')) {
        void navigate({ to: '/login', replace: true })
      }
    })
    return () => setUnauthorizedHandler(null)
  }, [navigate, pathname, qc])

  return <Outlet />
}

function AuthenticatedShell() {
  const navigate = useNavigate()
  const meQuery = useQuery({
    queryKey: ['auth', 'me'],
    queryFn: () => api.me(true),
    retry: false,
    staleTime: 60_000,
  })

  useEffect(() => {
    if (meQuery.isError) {
      void navigate({ to: '/login', replace: true })
    }
  }, [meQuery.isError, navigate])

  if (meQuery.isLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center text-sm text-muted-foreground">
        正在验证登录状态...
      </div>
    )
  }

  if (!meQuery.data) {
    return null
  }

  return (
    <AppLayout user={meQuery.data}>
      <Outlet />
    </AppLayout>
  )
}

const rootRoute = createRootRoute({
  component: RootComponent,
})

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/login',
  component: LoginPage,
})

const appRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: 'app',
  component: AuthenticatedShell,
})

const overviewRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/',
  component: () => <NodesPage title="概览" />,
})

const nodesRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/nodes',
  component: () => <NodesPage title="节点" />,
})

const nodeDetailRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/nodes/$nodeId',
  component: function NodeDetailRouteComponent() {
    const { nodeId } = nodeDetailRoute.useParams()
    const id = Number(nodeId)
    if (!Number.isInteger(id) || id <= 0) {
      return <div className="py-12 text-center text-sm text-destructive">无效的节点 ID</div>
    }
    return <NodeDetailPage nodeId={id} />
  },
})

const auditRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/audit',
  component: AuditLogsPage,
})

const routeTree = rootRoute.addChildren([
  loginRoute,
  appRoute.addChildren([overviewRoute, nodesRoute, nodeDetailRoute, auditRoute]),
])

export const router = createRouter({
  routeTree,
  basepath: getBasePath(),
  defaultNotFoundComponent: () => (
    <div className="py-12 text-center text-sm text-muted-foreground">页面不存在</div>
  ),
})

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
