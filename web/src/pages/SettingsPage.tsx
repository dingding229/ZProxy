import { Suspense, lazy } from 'react'
import { useSessions } from '@/api/sessions'
import { Skeleton } from '@/components/ui/skeleton'
import { SettingsBasicFormCard } from './settings/SettingsBasicFormCard'
import { SettingsPasswordSessionsPanel } from './settings/SettingsPasswordSessionsPanel'

const BackupSection = lazy(() =>
  import('@/components/settings/BackupSection').then((m) => ({ default: m.BackupSection })),
)
const AccountSecuritySection = lazy(() =>
  import('@/components/settings/AccountSecuritySection').then((m) => ({
    default: m.AccountSecuritySection,
  })),
)
const IpGeoSection = lazy(() =>
  import('@/components/settings/IpGeoSection').then((m) => ({ default: m.IpGeoSection })),
)
const AgentReleaseSection = lazy(() =>
  import('@/components/settings/AgentReleaseSection').then((m) => ({
    default: m.AgentReleaseSection,
  })),
)
const AboutSection = lazy(() =>
  import('@/components/settings/AboutSection').then((m) => ({ default: m.AboutSection })),
)
const AlertsSection = lazy(() =>
  import('@/components/settings/AlertsSection').then((m) => ({ default: m.AlertsSection })),
)
const SubSecuritySection = lazy(() =>
  import('@/components/settings/SubSecuritySection').then((m) => ({
    default: m.SubSecuritySection,
  })),
)
const StatusPageSection = lazy(() =>
  import('@/components/settings/StatusPageSection').then((m) => ({
    default: m.StatusPageSection,
  })),
)

export function SettingsPage() {
  const sessionsQ = useSessions()
  const sessions = sessionsQ.data?.sessions ?? []
  const currentSession = sessions.find((s) => s.current)

  return (
    <div className="flex flex-col gap-5">
      <div>
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">系统设置</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">
          主控基础参数、反代信任与管理员安全配置
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <SettingsBasicFormCard currentSession={currentSession} />
        <SettingsPasswordSessionsPanel
          sessions={sessions}
          sessionsLoading={sessionsQ.isLoading}
          sessionsError={sessionsQ.isError}
          sessionsErrorObj={sessionsQ.error}
          onRefetchSessions={() => sessionsQ.refetch()}
        />
      </div>

      <Suspense fallback={<Skeleton className="h-40 w-full" />}>
        <StatusPageSection />
      </Suspense>

      <Suspense fallback={<Skeleton className="h-40 w-full" />}>
        <AccountSecuritySection />
      </Suspense>

      <Suspense fallback={<Skeleton className="h-40 w-full" />}>
        <SubSecuritySection />
      </Suspense>

      <Suspense fallback={<Skeleton className="h-40 w-full" />}>
        <AlertsSection />
      </Suspense>

      <Suspense fallback={<Skeleton className="h-40 w-full" />}>
        <IpGeoSection />
      </Suspense>

      <Suspense fallback={<Skeleton className="h-40 w-full" />}>
        <AgentReleaseSection />
      </Suspense>

      <Suspense fallback={<Skeleton className="h-40 w-full" />}>
        <BackupSection />
      </Suspense>

      <Suspense fallback={<Skeleton className="h-40 w-full" />}>
        <AboutSection />
      </Suspense>
    </div>
  )
}
