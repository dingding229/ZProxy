import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { RouterProvider } from '@tanstack/react-router'
import { Toaster } from 'sonner'
import { ThemeProvider, useTheme } from '@/lib/theme'
import { ApiError, getInjectedAppMeta } from '@/api/http'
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
      retry: (failureCount, error) => {
        if (error instanceof ApiError && error.status >= 400 && error.status < 500) {
          return false
        }
        return failureCount < 1
      },
      refetchOnWindowFocus: false,
      refetchIntervalInBackground: false,
    },
  },
})

function AppToaster() {
  const { resolved } = useTheme()
  return <Toaster theme={resolved} position="top-right" richColors />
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
