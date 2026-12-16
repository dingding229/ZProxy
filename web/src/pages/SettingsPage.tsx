import { Suspense, lazy, useEffect } from 'react'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { useSessions } from '@/api/sessions'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs } from '@/components/ui/tabs'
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
const SystemDiagnosticsCard = lazy(() =>
  import('@/components/settings/SystemDiagnosticsCard').then((m) => ({
    default: m.SystemDiagnosticsCard,
  })),
)
const AlertsSection = lazy(() =>
  import('@/components/settings/AlertsSection').then((m) => ({ default: m.AlertsSection })),
)
const SubSecuritySection = lazy(() =>
  import('@/components/settings/SubSecuritySection').then((m) => ({
    default: m.SubSecuritySection,
  })),
)
const ExtSubSettingsCard = lazy(() =>
  import('@/components/settings/ExtSubSettingsCard').then((m) => ({
    default: m.ExtSubSettingsCard,
  })),
)
const StatusPageSection = lazy(() =>
  import('@/components/settings/StatusPageSection').then((m) => ({
    default: m.StatusPageSection,
  })),
)

export type SettingsTab = 'basic' | 'subscription' | 'security' | 'alerts' | 'nodes' | 'backup'

const LEGACY_HASH_TO_TAB: Record<string, SettingsTab> = {
  '#settings-alerts': 'alerts',
  '#settings-backup': 'backup',
  '#settings-sub': 'subscription',
  '#settings-sub-security': 'subscription',
  '#settings-security': 'security',
  '#settings-nodes': 'nodes',
  '#settings-history': 'nodes',
  '#settings-access-log': 'nodes',
}

export function SettingsPage() {
  const navigate = useNavigate()
  const search = useSearch({ from: '/app/settings' })
  const activeTab: SettingsTab = search.tab ?? 'basic'

  useEffect(() => {
    const mapped = LEGACY_HASH_TO_TAB[window.location.hash]
    if (mapped && !search.tab) {
      void navigate({ to: '/settings', search: { tab: mapped }, replace: true })
    }
  }, [navigate, search.tab])

  const setActiveTab = (next: SettingsTab) => {
    void navigate({
      to: '/settings',
      search: next === 'basic' ? {} : { tab: next },
      replace: true,
    })
  }

  const sessionsQ = useSessions()
  const sessions = sessionsQ.data?.sessions ?? []
  const currentSession = sessions.find((s) => s.current)

  return (
    <div className="flex flex-col gap-5">
      <div>
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">系统设置</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">
          主控访问地址、订阅安全、管理员安全、告警通知与数据备份配置
        </p>
      </div>

      <div data-allow-h-scroll className="-mx-1 overflow-x-auto px-1 [scrollbar-width:none]">
        <Tabs
          value={activeTab}
          onChange={setActiveTab}
          className="flex-nowrap"
          items={[
            { value: 'basic', label: '基础与访问' },
            { value: 'subscription', label: '订阅' },
            { value: 'security', label: '安全' },
            { value: 'alerts', label: '通知告警' },
            { value: 'nodes', label: '服务器与数据' },
            { value: 'backup', label: '备份与关于' },
          ]}
        />
      </div>

      {activeTab === 'basic' && (
        <div className="flex flex-col gap-4">
          <SettingsBasicFormCard section="access" currentSession={currentSession} />
          <Suspense fallback={<Skeleton className="h-40 w-full" />}>
            <StatusPageSection />
          </Suspense>
        </div>
      )}

      {activeTab === 'subscription' && (
        <div className="flex flex-col gap-4">
          <SettingsBasicFormCard section="subscription" />
          <Suspense fallback={<Skeleton className="h-44 w-full" />}>
            <ExtSubSettingsCard />
          </Suspense>
          <Suspense fallback={<Skeleton className="h-40 w-full" />}>
            <SubSecuritySection />
          </Suspense>
        </div>
      )}

      {activeTab === 'security' && (
        <div className="flex flex-col gap-4">
          <SettingsPasswordSessionsPanel
            sessions={sessions}
            sessionsLoading={sessionsQ.isLoading}
            sessionsError={sessionsQ.isError}
            sessionsErrorObj={sessionsQ.error}
            onRefetchSessions={() => sessionsQ.refetch()}
          />
          <Suspense fallback={<Skeleton className="h-40 w-full" />}>
            <AccountSecuritySection />
          </Suspense>
        </div>
      )}

      {activeTab === 'alerts' && (
        <Suspense fallback={<Skeleton className="h-40 w-full" />}>
          <AlertsSection />
        </Suspense>
      )}

      {activeTab === 'nodes' && (
        <div className="flex flex-col gap-4">
          <Suspense fallback={<Skeleton className="h-40 w-full" />}>
            <AgentReleaseSection />
          </Suspense>
          <Suspense fallback={<Skeleton className="h-40 w-full" />}>
            <IpGeoSection />
          </Suspense>
          <SettingsBasicFormCard section="retention" />
        </div>
      )}

      {activeTab === 'backup' && (
        <div className="flex flex-col gap-4">
          <Suspense fallback={<Skeleton className="h-40 w-full" />}>
            <BackupSection />
          </Suspense>
          <Suspense fallback={<Skeleton className="h-40 w-full" />}>
            <SystemDiagnosticsCard />
          </Suspense>
          <Suspense fallback={<Skeleton className="h-40 w-full" />}>
            <AboutSection />
          </Suspense>
        </div>
      )}
    </div>
  )
}
