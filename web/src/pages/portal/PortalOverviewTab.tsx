import { useMemo, useState } from 'react'
import { Copy, QrCode, RefreshCw, Smartphone } from 'lucide-react'
import { toast } from 'sonner'
import {
  usePortalOnlineDevices,
  usePortalOverview,
  usePortalResetSubToken,
  usePortalSubscription,
} from '@/api/portal'
import { copyText } from '@/lib/clipboard'
import { fmtBytes, fmtTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { QRCodeSvg } from '@/components/ui/qr-code'

function formatExpiry(ts: number): string {
  if (!ts || ts <= 0) return '永久有效'
  return fmtTime(ts)
}

function planStatusBadge(status: string) {
  if (status === 'active') return <Badge variant="success">生效中</Badge>
  if (status === 'exhausted') return <Badge variant="warning">已用尽</Badge>
  if (status === 'expired') return <Badge variant="destructive">已到期</Badge>
  return <Badge variant="default">{status}</Badge>
}

export function PortalOverviewTab() {
  const overviewQ = usePortalOverview(true)
  const subQ = usePortalSubscription(true)
  const devicesQ = usePortalOnlineDevices(true)
  const resetSubMut = usePortalResetSubToken()

  const [selectedTarget, setSelectedTarget] = useState<string>('')
  const [qrOpen, setQrOpen] = useState(false)
  const [resetOpen, setResetOpen] = useState(false)
  const [resetPwd, setResetPwd] = useState('')

  const sub = subQ.data
  const activeSubURL = useMemo(() => {
    if (!sub) return ''
    if (!selectedTarget) return sub.url
    return sub.targets.find((t) => t.name === selectedTarget)?.url ?? sub.url
  }, [sub, selectedTarget])

  const overview = overviewQ.data
  const dailyPoints = overview?.daily_30d ?? []
  const maxDailyTotal = dailyPoints.reduce((m, p) => Math.max(m, p.up + p.down), 1)
  const remainingTotal =
    overview && !overview.unlimited && overview.total_quota > 0
      ? Math.max(0, overview.total_quota - overview.total_used)
      : null

  const handleCopySubURL = async () => {
    const ok = await copyText(activeSubURL)
    if (ok) toast.success('订阅链接已复制')
    else toast.error('复制失败，请手动复制')
  }

  const handleResetSub = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await resetSubMut.mutateAsync(resetPwd)
      setResetPwd('')
      setResetOpen(false)
      toast.success('订阅令牌已重置，旧订阅链接已立即失效')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '重置失败，请检查密码')
    }
  }

  return (
    <>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Card>
          <CardContent className="pt-4">
            <div className="text-[12px] text-muted-foreground">已用套餐流量</div>
            <div className="mt-1 tabular-mono text-[18px] font-bold">
              {overviewQ.isLoading ? (
                <Skeleton className="h-6 w-20" />
              ) : (
                fmtBytes(overview?.total_used ?? 0)
              )}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4">
            <div className="text-[12px] text-muted-foreground">剩余可用流量</div>
            <div className="mt-1 tabular-mono text-[18px] font-bold">
              {overviewQ.isLoading ? (
                <Skeleton className="h-6 w-20" />
              ) : remainingTotal === null ? (
                '不限量'
              ) : (
                fmtBytes(remainingTotal)
              )}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4">
            <div className="text-[12px] text-muted-foreground">累计总流量</div>
            <div className="mt-1 tabular-mono text-[18px] font-bold">
              {overviewQ.isLoading ? (
                <Skeleton className="h-6 w-20" />
              ) : (
                fmtBytes((overview?.total_up ?? 0) + (overview?.total_down ?? 0))
              )}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4">
            <div className="text-[12px] text-muted-foreground">当前活跃套餐</div>
            <div className="mt-1 tabular-mono text-[18px] font-bold">
              {overviewQ.isLoading ? (
                <Skeleton className="h-6 w-12" />
              ) : (
                `${(overview?.plans ?? []).filter((p) => p.status === 'active').length} 个`
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>我的套餐</CardTitle>
          <CardDescription>当前绑定的套餐额度、重置周期与到期时间</CardDescription>
        </CardHeader>
        <CardContent>
          {overviewQ.isLoading ? (
            <Skeleton className="h-20 w-full" />
          ) : (overview?.plans ?? []).length === 0 ? (
            <div className="py-6 text-center text-[13px] text-muted-foreground">
              当前未绑定套餐（按不限量使用）
            </div>
          ) : (
            <div className="flex flex-col gap-3">
              {(overview?.plans ?? []).map((p) => {
                const pct =
                  p.quota_bytes > 0
                    ? Math.min(100, Math.round((p.used_bytes / p.quota_bytes) * 100))
                    : 0
                return (
                  <div
                    key={p.id}
                    className="flex flex-col gap-2 rounded-[8px] border border-border bg-muted/20 p-3.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="text-[14px] font-semibold">{p.plan_name}</span>
                        {planStatusBadge(p.status)}
                      </div>
                      <span className="text-[12px] text-muted-foreground">
                        到期：{formatExpiry(p.expires_at)}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-muted-foreground">
                      <span className="tabular-mono">
                        已用 {fmtBytes(p.used_bytes)} /{' '}
                        {p.quota_bytes > 0 ? fmtBytes(p.quota_bytes) : '不限量'}
                      </span>
                      {p.next_reset_at > 0 && <span>下次重置：{fmtTime(p.next_reset_at)}</span>}
                    </div>
                    {p.quota_bytes > 0 && (
                      <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
                        <div
                          className={cn(
                            'h-full rounded-full transition-all',
                            pct >= 90 ? 'bg-destructive' : pct >= 75 ? 'bg-warning' : 'bg-primary',
                          )}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>订阅链接</CardTitle>
              <CardDescription>复制或扫码导入到代理客户端，泄露时可重置订阅令牌</CardDescription>
            </div>
            <div className="flex items-center gap-2">
              <Button size="sm" variant="outline" onClick={() => setQrOpen(true)} disabled={!activeSubURL}>
                <QrCode className="size-3.5" />
                二维码
              </Button>
              <Button size="sm" variant="outline" onClick={() => setResetOpen(true)}>
                <RefreshCw className="size-3.5" />
                重置令牌
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {subQ.isLoading ? (
            <Skeleton className="h-16 w-full" />
          ) : sub ? (
            <>
              <div className="flex flex-wrap gap-1.5">
                <Button
                  size="sm"
                  variant={selectedTarget === '' ? 'default' : 'outline'}
                  onClick={() => setSelectedTarget('')}
                >
                  自动识别
                </Button>
                {sub.targets
                  .filter((t) => t.implemented)
                  .map((t) => (
                    <Button
                      key={t.name}
                      size="sm"
                      variant={selectedTarget === t.name ? 'default' : 'outline'}
                      onClick={() => setSelectedTarget(t.name)}
                    >
                      {t.display_name}
                    </Button>
                  ))}
              </div>

              <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                <code className="min-w-0 flex-1 break-all rounded-[8px] border border-border bg-muted/40 px-3 py-2 tabular-mono text-[12px]">
                  {activeSubURL}
                </code>
                <Button variant="outline" size="sm" onClick={() => void handleCopySubURL()}>
                  <Copy className="size-3.5" />
                  复制链接
                </Button>
              </div>
            </>
          ) : null}
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>近 30 天用量趋势</CardTitle>
            <CardDescription>按天汇总的上下行流量</CardDescription>
          </CardHeader>
          <CardContent>
            {dailyPoints.length === 0 ? (
              <div className="py-8 text-center text-[13px] text-muted-foreground">暂无近期流量数据</div>
            ) : (
              <div className="flex h-36 items-end gap-1 pt-2">
                {dailyPoints.map((pt) => {
                  const total = pt.up + pt.down
                  const hPct = Math.max(4, Math.round((total / maxDailyTotal) * 100))
                  return (
                    <div
                      key={pt.ts}
                      title={`${fmtTime(pt.ts)}：${fmtBytes(total)}（↑${fmtBytes(pt.up)} ↓${fmtBytes(pt.down)}）`}
                      className="flex h-full flex-1 flex-col justify-end"
                    >
                      <div
                        className="w-full rounded-t-[3px] bg-primary/80 transition-all hover:bg-primary"
                        style={{ height: `${hPct}%` }}
                      />
                    </div>
                  )
                })}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Smartphone className="size-4 text-muted-foreground" />
              <CardTitle>在线设备</CardTitle>
            </div>
            <CardDescription>当前活跃连接的来源 IP</CardDescription>
          </CardHeader>
          <CardContent>
            {devicesQ.isLoading ? (
              <Skeleton className="h-24 w-full" />
            ) : !devicesQ.data?.available || devicesQ.data.devices.length === 0 ? (
              <div className="py-8 text-center text-[13px] text-muted-foreground">暂无数据</div>
            ) : (
              <div className="flex flex-col gap-2">
                {devicesQ.data.devices.map((d) => (
                  <div
                    key={d.ip}
                    className="flex items-center justify-between rounded-[8px] border border-border px-3 py-2 text-[12px]"
                  >
                    <span className="tabular-mono font-medium">{d.ip}</span>
                    <span className="text-muted-foreground">{d.location || '—'}</span>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <Dialog
        open={qrOpen}
        onOpenChange={setQrOpen}
        title="订阅二维码"
        description="使用代理客户端扫描下方二维码导入订阅"
        footer={
          <Button variant="outline" size="sm" onClick={() => setQrOpen(false)}>
            关闭
          </Button>
        }
      >
        <div className="flex justify-center py-2">
          {activeSubURL && <QRCodeSvg value={activeSubURL} size={220} ariaLabel="订阅二维码" />}
        </div>
      </Dialog>

      <Dialog
        open={resetOpen}
        onOpenChange={setResetOpen}
        title="重置订阅令牌"
        description="重置后旧订阅链接将立即失效，所有客户端需重新导入新链接。请输入当前登录密码确认。"
      >
        <form onSubmit={(e) => void handleResetSub(e)} className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="p-reset-sub-pwd">当前密码</Label>
            <Input
              id="p-reset-sub-pwd"
              type="password"
              value={resetPwd}
              onChange={(e) => setResetPwd(e.target.value)}
              required
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={() => setResetOpen(false)}>
              取消
            </Button>
            <Button type="submit" variant="destructive" disabled={resetSubMut.isPending}>
              确认重置
            </Button>
          </div>
        </form>
      </Dialog>
    </>
  )
}
