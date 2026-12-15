import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { RouterProvider } from '@tanstack/react-router'
import { Toaster } from 'sonner'
import { ThemeProvider, useTheme } from '@/lib/theme'
import { getInjectedAppMeta } from '@/api/http'
import { installGlobalErrorHandlers } from '@/lib/errorReporter'
import { ErrorBoundary } from '@/components/ErrorBoundary'
import { router } from '@/router'
import './index.css'

const isPortalApp = getInjectedAppMeta()?.app === 'portal'
installGlobalErrorHandlers(isPortalApp)

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      // GET 超时与退避重试已统一在 api/http.ts 内处理（10s 超时 + 最多重试 2 次），避免叠加放大。
      retry: false,
      refetchOnWindowFocus: false,
      refetchIntervalInBackground: false,
    },
  },
})

function AppToaster() {
  const { resolved } = useTheme()
  return (
    <Toaster
      theme={resolved}
      position="top-right"
      offset={{ top: 60, right: 16 }}
      mobileOffset={{ top: 60, right: 12, left: 12 }}
      richColors
    />
  )
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ErrorBoundary portal={isPortalApp}>
      <QueryClientProvider client={queryClient}>
        <ThemeProvider>
          <RouterProvider router={router} />
          <AppToaster />
        </ThemeProvider>
      </QueryClientProvider>
    </ErrorBoundary>
  </StrictMode>,
)
