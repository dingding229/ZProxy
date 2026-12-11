import { Suspense, lazy, useMemo, useState } from 'react'
import {
  AlertTriangle,
  ArrowRight,
  Check,
  Copy,
  Download,
  QrCode,
  RefreshCw,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  usePortalOnlineDevices,
  usePortalOverview,
  usePortalSubscription,
  type PortalPlan,
} from '@/api/portal'
import { copyText } from '@/lib/clipboard'
import { calcPct, fmtBytes, fmtTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle, KpiCard } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Progress } from '@/components/ui/progress'
import { Skeleton } from '@/components/ui/skeleton'

const QRCodeSvg = lazy(() =>
  import('@/components/ui/qr-code').then((m) => ({ default: m.QRCodeSvg })),
)
import { BarChart } from '@/components/charts/BarChart'
import type { SeriesPoint } from '@/components/charts/AreaChart'
import { chooseByteUnit } from '@/components/charts/nice-ticks'
import {
  PORTAL_PLATFORMS,
  computeAvgDailyBytes,
  computePlanForecast,
  daysUntil,
  detectClientPlatform,
  formatCNDate,
  formatPeriodKind,
  formatShortDate,
  resolveSubUrlForClient,
  type PortalTab,
} from './portalUtils'

function planStatusBadge(plan: PortalPlan) {
  if (plan.status === 'expired') return <Badge variant="destructive">已到期</Badge>
  if (plan.status === 'disabled') return <Badge variant="default">已停用</Badge>
  if (plan.status === 'exhausted' || (plan.quota_bytes > 0 && plan.remaining_bytes <= 0)) {
    return <Badge variant="destructive">已用尽</Badge>
  }
  if (plan.quota_bytes > 0 && plan.remaining_bytes / plan.quota_bytes < 0.1) {
    return <Badge variant="warning">余量紧张</Badge>
  }
  if (plan.status === 'active') return <Badge variant="success">生效中</Badge>
  return <Badge variant="default">{plan.status}</Badge>
}

export function PortalOverviewTab({ onNavigate }: { onNavigate: (tab: PortalTab) => void }) {
  const overviewQ = usePortalOverview(true)
  const subQ = usePortalSubscription(true)
  const devicesQ = usePortalOnlineDevices(true)

  const [qrOpen, setQrOpen] = useState(false)
  const [copied, setCopied] = useState(false)

  const detectedPlat = useMemo(() => {
    const id = detectClientPlatform()
    return PORTAL_PLATFORMS.find((p) => p.id === id) ?? PORTAL_PLATFORMS[0]
  }, [])
  const recommendedClient = useMemo(
    () => detectedPlat.clients.find((c) => c.recommended) ?? detectedPlat.clients[0],
    [detectedPlat],
  )

  const sub = subQ.data
  const quickSubUrl = useMemo(
    () => resolveSubUrlForClient(sub, recommendedClient),
    [sub, recommendedClient],
  )

  const overview = overviewQ.data
  const plans = useMemo(() => overview?.plans ?? [], [overview?.plans])
  const daily30d = useMemo(() => overview?.daily_30d ?? [], [overview?.daily_30d])
  const avgDailyBytes = useMemo(() => computeAvgDailyBytes(daily30d), [daily30d])

  const activePlans = useMemo(() => plans.filter((p) => p.status === 'active'), [plans])
  const hasActivePlan = activePlans.length > 0

  const primaryPlan = useMemo(() => {
    return activePlans[0] ?? plans[0] ?? null
  }, [activePlans, plans])

  const remainingTotal = useMemo(() => {
    if (!overview || !hasActivePlan || overview.unlimited || overview.total_quota <= 0) return null
    return Math.max(0, overview.total_quota - overview.total_used)
  }, [overview, hasActivePlan])

  const { chartData, chartUnit } = useMemo<{ chartData: SeriesPoint[]; chartUnit: string }>(() => {
    if (!daily30d.length) return { chartData: [], chartUnit: 'GiB' }
    const maxBytes = Math.max(...daily30d.map((p) => p.up + p.down), 1)
    const { divisor, unit } = chooseByteUnit(maxBytes)
    return {
      chartData: daily30d.map((p) => ({
        label: fmtTime(p.ts, 'md'),
        up: p.up / divisor,
        down: p.down / divisor,
      })),
      chartUnit: unit,
    }
  }, [daily30d])

  const alertBanner = useMemo(() => {
    if (!plans.length) return null
    const targetPlans = hasActivePlan ? activePlans : plans
    for (const p of targetPlans) {
      const fc = computePlanForecast(p)
      if (fc && (fc.tone === 'danger' || fc.tone === 'warning')) {
        return { planName: p.plan_name, ...fc }
      }
    }
    return null
  }, [plans, activePlans, hasActivePlan])

  const handleOneClickImport = () => {
    if (!quickSubUrl) return
    if (recommendedClient.buildSchemeUrl) {
      window.location.href = recommendedClient.buildSchemeUrl(quickSubUrl)
      toast.success(`正在打开 ${recommendedClient.name} 导入订阅`)
      return
    }
    void handleCopy()
  }

  const handleCopy = async () => {
    if (!quickSubUrl) return
    const ok = await copyText(quickSubUrl)
    if (ok) {
      setCopied(true)
      toast.success('订阅链接已复制')
      window.setTimeout(() => setCopied(false), 2000)
    } else {
      toast.error('复制失败，请手动复制')
    }
  }

  if (overviewQ.isLoading && !overview) {
    return (
      <div className="flex flex-col gap-5">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">概览</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">正在加载套餐额度与使用情况…</p>
        </div>
        <div className="grid grid-cols-2 gap-3 md:gap-4 lg:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="rounded-[10px] border border-border bg-card p-5">
              <Skeleton className="h-3 w-20" />
              <Skeleton className="mt-2.5 h-7 w-28" />
              <Skeleton className="mt-2 h-3 w-32" />
            </div>
          ))}
        </div>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.6fr_1fr]">
          <Card><CardContent><Skeleton className="h-[180px] w-full" /></CardContent></Card>
          <Card><CardContent><Skeleton className="h-[180px] w-full" /></CardContent></Card>
        </div>
      </div>
    )
  }

  if (overviewQ.isError) {
    return (
      <div className="flex flex-col gap-5">
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">概览</h1>
        <ErrorState
          title="暂时无法加载账户数据"
          message={overviewQ.error instanceof Error ? overviewQ.error.message : '请稍后重试'}
          onRetry={() => {
            void overviewQ.refetch()
            void subQ.refetch()
            void devicesQ.refetch()
          }}
        />
      </div>
    )
  }

  const onlineDevices = devicesQ.data?.available ? devicesQ.data.devices : []
  const onlineConns = devicesQ.data?.available ? devicesQ.data.online_conns : 0
  const periodLabel = formatPeriodKind(primaryPlan?.period_kind)

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">概览</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            查看剩余流量、套餐有效期与快捷订阅导入
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            void overviewQ.refetch()
            void devicesQ.refetch()
          }}
          disabled={overviewQ.isFetching}
        >
          <RefreshCw className={cn('size-3.5', overviewQ.isFetching && 'animate-spin')} />
          刷新
        </Button>
      </div>

      {alertBanner && (
        <div
          className={cn(
            'flex items-start gap-2.5 rounded-[8px] border px-4 py-3 text-[13px]',
            alertBanner.tone === 'danger'
              ? 'border-destructive-border bg-destructive-soft text-destructive'
              : 'border-warning-border bg-warning-soft text-warning',
          )}
        >
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <div className="min-w-0 leading-relaxed">
            <span className="font-semibold">{alertBanner.planName}：</span>
            <span>{alertBanner.text}</span>
            {alertBanner.actionHint && (
              <span className="opacity-90">
                {/[。！？]$/.test(alertBanner.text) ? ' ' : '。'}
                {alertBanner.actionHint}
              </span>
            )}
          </div>
        </div>
      )}

      {/* Row 1: KPI Cards (same style as DashboardPage) */}
      <div className="grid grid-cols-2 gap-3 md:gap-4 lg:grid-cols-4">
        <KpiCard
          label="剩余流量"
          badge={
            plans.length === 0 || (hasActivePlan && overview?.unlimited) ? (
              <Badge variant="teal">不限量</Badge>
            ) : primaryPlan ? (
              planStatusBadge(primaryPlan)
            ) : undefined
          }
          value={
            plans.length === 0 || (hasActivePlan && overview?.unlimited)
              ? '不限量'
              : hasActivePlan && remainingTotal !== null
                ? fmtBytes(remainingTotal)
                : primaryPlan?.status === 'expired'
                  ? '已到期'
                  : primaryPlan?.status === 'disabled'
                    ? '已停用'
                    : primaryPlan && primaryPlan.quota_bytes > 0
                      ? fmtBytes(Math.max(0, primaryPlan.remaining_bytes))
                      : '—'
          }
          meta={
            plans.length === 0 || (hasActivePlan && overview?.unlimited) ? (
              <span>累计已用 {fmtBytes((overview?.total_up ?? 0) + (overview?.total_down ?? 0))}</span>
            ) : hasActivePlan && remainingTotal !== null ? (
              <span>
                已用 {fmtBytes(overview?.total_used ?? 0)} / {fmtBytes(overview?.total_quota ?? 0)}
              </span>
            ) : primaryPlan && primaryPlan.quota_bytes > 0 ? (
              <span>
                已用 {fmtBytes(primaryPlan.used_bytes)} / {fmtBytes(primaryPlan.quota_bytes)}
              </span>
            ) : (
              <span>累计已用 {fmtBytes((overview?.total_up ?? 0) + (overview?.total_down ?? 0))}</span>
            )
          }
        />

        <KpiCard
          label="到期时间"
          value={
            primaryPlan && primaryPlan.expires_at > 0 ? (
              <>
                <span className="hidden md:inline">{formatCNDate(primaryPlan.expires_at)}</span>
                <span className="md:hidden">{formatShortDate(primaryPlan.expires_at)}</span>
              </>
            ) : (
              '长期有效'
            )
          }
          meta={
            primaryPlan && primaryPlan.expires_at > 0 ? (
              primaryPlan.status === 'expired' || daysUntil(primaryPlan.expires_at) === 0 ? (
                <span className="text-destructive">已到期，请联系管理员续期</span>
              ) : (
                <span>还有 {daysUntil(primaryPlan.expires_at)} 天</span>
              )
            ) : (
              <span>无到期限制</span>
            )
          }
        />

        <KpiCard
          label="下次重置"
          value={
            primaryPlan?.status === 'expired'
              ? '—'
              : primaryPlan && primaryPlan.next_reset_at > 0
                ? formatCNDate(primaryPlan.next_reset_at)
                : '不重置'
          }
          meta={
            primaryPlan?.status === 'expired' ? (
              <span className="text-destructive">套餐已到期</span>
            ) : primaryPlan && primaryPlan.next_reset_at > 0 ? (
              <span>
                还有 {daysUntil(primaryPlan.next_reset_at)} 天
                {periodLabel ? ` · ${periodLabel}` : ''}
              </span>
            ) : overview?.unlimited || !primaryPlan ? (
              <span>无重置周期</span>
            ) : (
              <span>{periodLabel || '一次性额度'}</span>
            )
          }
        />

        <KpiCard
          label="在线设备"
          value={
            devicesQ.isLoading ? (
              <Skeleton className="h-6 w-14" />
            ) : devicesQ.data?.available ? (
              `${onlineDevices.length} 台`
            ) : (
              '—'
            )
          }
          meta={
            devicesQ.data?.available ? (
              onlineDevices.length > 0 ? (
                <span>{onlineConns} 条活跃连接</span>
              ) : (
                <span>当前无设备连接</span>
              )
            ) : (
              <span>暂不可用</span>
            )
          }
        />
      </div>

      {/* Row 2: Plans (left) + Quick Subscription Install (right) */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.6fr_1fr]">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>我的套餐</CardTitle>
              <CardDescription>
                {plans.length > 1
                  ? `当前共有 ${plans.length} 个套餐`
                  : '当前绑定的套餐额度、有效期与余量预测'}
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            {plans.length === 0 ? (
              <div className="rounded-[8px] border border-border bg-muted/40 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="text-[14px] font-semibold text-foreground">长期不限量</span>
                    <Badge variant="success">生效中</Badge>
                  </div>
                  <span className="tabular-mono text-[12px] text-muted-foreground">
                    累计已用 {fmtBytes((overview?.total_up ?? 0) + (overview?.total_down ?? 0))}
                  </span>
                </div>
                <p className="mb-0 mt-1.5 text-[12px] text-muted-foreground">
                  当前账号未绑定固定流量套餐，无流量与周期上限。
                </p>
              </div>
            ) : (
              <div className="flex flex-col gap-3">
                {plans.map((p) => {
                  const usedPct = calcPct(p.used_bytes, p.quota_bytes)
                  const remPct = p.quota_bytes > 0 ? Math.max(0, 100 - usedPct) : 100
                  const isDanger =
                    p.status === 'expired' ||
                    p.status === 'disabled' ||
                    p.status === 'exhausted' ||
                    (p.quota_bytes > 0 && p.remaining_bytes <= 0)
                  const isWarn = !isDanger && p.quota_bytes > 0 && remPct < 10
                  const fc = computePlanForecast(p)
                  const pKind = formatPeriodKind(p.period_kind)

                  return (
                    <div
                      key={p.id}
                      className="flex flex-col gap-2.5 rounded-[8px] border border-border bg-muted/30 p-3.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-[14px] font-semibold text-foreground">{p.plan_name}</span>
                          {planStatusBadge(p)}
                          {pKind && <Badge variant="default">{pKind}</Badge>}
                          {p.rate_mbps > 0 && <Badge variant="info">限速 {p.rate_mbps} Mbps</Badge>}
                        </div>
                        <span className="text-[12px] text-muted-foreground">
                          {p.expires_at > 0
                            ? `${formatCNDate(p.expires_at)}到期${p.status !== 'expired' ? `（剩 ${daysUntil(p.expires_at)} 天）` : ''}`
                            : '永久有效'}
                        </span>
                      </div>

                      {p.quota_bytes > 0 ? (
                        <>
                          <Progress
                            value={usedPct}
                            warn={isWarn || usedPct >= 75}
                            danger={isDanger || usedPct >= 90}
                            size="md"
                          />
                          <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-muted-foreground">
                            <span className="tabular-mono">
                              还剩 <strong className="font-semibold text-foreground">{fmtBytes(Math.max(0, p.remaining_bytes))}</strong>
                              {' '}· 已用 {fmtBytes(p.used_bytes)} / {fmtBytes(p.quota_bytes)}
                            </span>
                            {p.next_reset_at > 0 && p.status !== 'expired' && (
                              <span>{formatCNDate(p.next_reset_at)}重置</span>
                            )}
                          </div>
                        </>
                      ) : (
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-muted-foreground">
                          <span>不限量 · 本周期已用 {fmtBytes(p.used_bytes)}</span>
                          {p.next_reset_at > 0 && p.status !== 'expired' && (
                            <span>{formatCNDate(p.next_reset_at)}重置</span>
                          )}
                        </div>
                      )}

                      {fc && (
                        <div
                          className={cn(
                            'rounded-[6px] px-2.5 py-1.5 text-[12px]',
                            fc.tone === 'danger'
                              ? 'bg-destructive-soft text-destructive'
                              : fc.tone === 'warning'
                                ? 'bg-warning-soft text-warning'
                                : 'bg-muted text-muted-foreground',
                          )}
                        >
                          {fc.text}
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="flex flex-col">
          <CardHeader>
            <div>
              <CardTitle>快速安装订阅</CardTitle>
              <CardDescription>已按当前设备（{detectedPlat.label}）匹配推荐软件</CardDescription>
            </div>
          </CardHeader>
          <CardContent className="flex flex-1 flex-col justify-between gap-4">
            {subQ.isLoading ? (
              <Skeleton className="h-28 w-full" />
            ) : !sub ? (
              <EmptyState compact title="暂无可用订阅链接" description="请联系管理员检查账号状态。" />
            ) : (
              <>
                <div className="rounded-[8px] border border-border bg-muted/30 p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[14px] font-semibold text-foreground">
                      {recommendedClient.name}
                    </span>
                    <Badge variant="teal">推荐</Badge>
                  </div>
                  <p className="mb-0 mt-1 text-[12px] text-muted-foreground">
                    {recommendedClient.desc}
                  </p>
                </div>

                <div className="flex flex-col gap-2">
                  <div className="grid grid-cols-2 gap-2">
                    <Button
                      variant="default"
                      size="sm"
                      onClick={handleOneClickImport}
                      disabled={!quickSubUrl}
                    >
                      {recommendedClient.buildSchemeUrl ? (
                        <>
                          <Download className="size-3.5" />
                          一键导入
                        </>
                      ) : copied ? (
                        <>
                          <Check className="size-3.5" />
                          已复制
                        </>
                      ) : (
                        <>
                          <Copy className="size-3.5" />
                          复制链接
                        </>
                      )}
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => setQrOpen(true)}
                      disabled={!quickSubUrl}
                    >
                      <QrCode className="size-3.5" />
                      二维码
                    </Button>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    className="w-full"
                    onClick={() => onNavigate('subscription')}
                  >
                    切换其他设备或查看安装步骤
                    <ArrowRight className="size-3.5" />
                  </Button>
                </div>
              </>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Row 3: 30-day usage stacked bar chart */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>近 30 天用量</CardTitle>
            <CardDescription>
              按天汇总的上下行流量{avgDailyBytes > 0 ? ` · 近 7 天日均 ${fmtBytes(avgDailyBytes)}` : ''}
            </CardDescription>
          </div>
          <Button variant="outline" size="sm" onClick={() => onNavigate('usage')}>
            查看完整用量
            <ArrowRight className="size-3.5" />
          </Button>
        </CardHeader>
        <CardContent>
          <BarChart
            data={chartData}
            stacked
            unit={chartUnit}
            height={224}
            emptyText="暂无近期流量记录，安装订阅并开始使用后会按天汇总"
          />
          {chartData.length > 0 && (
            <div className="mt-3 flex flex-wrap items-center gap-4 text-[12px] text-muted-foreground">
              <span className="inline-flex items-center gap-1.5">
                <span className="inline-block size-2.5 rounded-[2px]" style={{ backgroundColor: 'var(--chart-down)' }} />
                下行（累计 {fmtBytes(overview?.total_down ?? 0)}）
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="inline-block size-2.5 rounded-[2px]" style={{ backgroundColor: 'var(--chart-up)' }} />
                上行（累计 {fmtBytes(overview?.total_up ?? 0)}）
              </span>
            </div>
          )}
        </CardContent>
      </Card>

      <Dialog
        open={qrOpen}
        onOpenChange={setQrOpen}
        title="扫码导入订阅"
        description="打开另一台手机或平板上的代理软件，扫一扫即可导入订阅"
        footer={
          <>
            <Button variant="outline" size="sm" onClick={() => void handleCopy()}>
              {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
              {copied ? '已复制' : '复制链接'}
            </Button>
            <Button variant="outline" size="sm" onClick={() => setQrOpen(false)}>
              关闭
            </Button>
          </>
        }
      >
        <div className="flex justify-center py-2">
          {qrOpen && quickSubUrl && (
            <Suspense fallback={<Skeleton className="size-[220px]" />}>
              <QRCodeSvg value={quickSubUrl} size={220} ariaLabel="订阅二维码" />
            </Suspense>
          )}
        </div>
      </Dialog>
    </div>
  )
}
