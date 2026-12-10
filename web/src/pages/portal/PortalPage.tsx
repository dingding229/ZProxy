import { useEffect, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { LogOut, ShieldCheck } from 'lucide-react'
import { setPortalUnauthorizedHandler } from '@/api/http'
import { portalKeys, usePortalLogout, usePortalMe } from '@/api/portal'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { PortalLoginPage } from '@/pages/portal/PortalLoginPage'
import { PortalOverviewTab } from './PortalOverviewTab'
import { PortalSecurityTab } from './PortalSecurityTab'

export function PortalPage() {
  const qc = useQueryClient()
  const meQ = usePortalMe(true)
  const logoutMut = usePortalLogout()
  const [tab, setTab] = useState<'overview' | 'security'>('overview')

  useEffect(() => {
    setPortalUnauthorizedHandler(() => {
      qc.setQueryData(portalKeys.me, null)
      qc.removeQueries({
        queryKey: ['portal'],
        predicate: (q) => q.queryKey[1] !== 'config' && q.queryKey[1] !== 'me',
      })
    })
    return () => setPortalUnauthorizedHandler(null)
  }, [qc])

  if (meQ.isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center text-[13px] text-muted-foreground">
        正在加载用户门户...
      </div>
    )
  }

  if (!meQ.data?.user) {
    return <PortalLoginPage onSuccess={() => void meQ.refetch()} />
  }

  const user = meQ.data.user

  return (
    <div className="min-h-screen bg-background">
      <header className="sticky top-0 z-20 border-b border-border bg-card/90 backdrop-blur">
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-3 px-4 py-3">
          <div className="flex min-w-0 items-center gap-2.5">
            <ShieldCheck className="size-5 shrink-0 text-primary" />
            <div className="min-w-0">
              <div className="truncate text-[15px] font-bold tracking-[-0.02em]">ZProxy 用户门户</div>
              <div className="truncate text-[12px] text-muted-foreground">{user.name}</div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <div className="flex rounded-[8px] border border-border bg-muted/40 p-0.5 text-[12px]">
              <button
                type="button"
                onClick={() => setTab('overview')}
                className={cn(
                  'rounded-[6px] px-2.5 py-1 font-medium transition-colors',
                  tab === 'overview'
                    ? 'bg-background text-foreground shadow-xs'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                概览与订阅
              </button>
              <button
                type="button"
                onClick={() => setTab('security')}
                className={cn(
                  'rounded-[6px] px-2.5 py-1 font-medium transition-colors',
                  tab === 'security'
                    ? 'bg-background text-foreground shadow-xs'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                安全设置
              </button>
            </div>
            <Button
              size="sm"
              variant="outline"
              disabled={logoutMut.isPending}
              onClick={() => void logoutMut.mutateAsync()}
            >
              <LogOut className="size-3.5" />
              <span className="hidden sm:inline">退出</span>
            </Button>
          </div>
        </div>
      </header>

      <main className="mx-auto flex max-w-5xl flex-col gap-4 px-4 py-5">
        {tab === 'overview' ? <PortalOverviewTab /> : <PortalSecurityTab user={user} />}
      </main>
    </div>
  )
}
