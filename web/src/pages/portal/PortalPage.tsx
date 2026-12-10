import { useEffect, useMemo, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import qrcode from 'qrcode-generator'
import {
  Copy,
  KeyRound,
  LogOut,
  QrCode,
  RefreshCw,
  Shield,
  ShieldCheck,
  Smartphone,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import { setPortalUnauthorizedHandler } from '@/api/http'
import {
  portalKeys,
  usePortalChangePassword,
  usePortalDeleteSession,
  usePortalLogout,
  usePortalMe,
  usePortalOnlineDevices,
  usePortalOverview,
  usePortalResetSubToken,
  usePortalRevokeOtherSessions,
  usePortalSessions,
  usePortalSubscription,
  usePortalTOTPConfirm,
  usePortalTOTPDisable,
  usePortalTOTPSetup,
} from '@/api/portal'
import { fmtBytes, fmtTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { PortalLoginPage } from '@/pages/portal/PortalLoginPage'

function PortalQRCode({ value, size = 180 }: { value: string; size?: number }) {
  const { modules, count } = useMemo(() => {
    const qr = qrcode(0, 'M')
    qr.addData(value)
    qr.make()
    const n = qr.getModuleCount()
    const cells: Array<{ r: number; c: number }> = []
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (qr.isDark(r, c)) cells.push({ r, c })
      }
    }
    return { modules: cells, count: n }
  }, [value])

  const quiet = 3
  const vb = count + quiet * 2
  return (
    <svg
      viewBox={`0 0 ${vb} ${vb}`}
      width={size}
      height={size}
      role="img"
      aria-label="二维码"
      className="block shrink-0 rounded-[10px] border border-border bg-white"
    >
      <rect x={0} y={0} width={vb} height={vb} fill="#ffffff" />
      {modules.map(({ r, c }) => (
        <rect key={`${r}-${c}`} x={c + quiet} y={r + quiet} width={1} height={1} fill="#111827" />
      ))}
    </svg>
  )
}

function copyText(text: string, label = '已复制到剪贴板') {
  void navigator.clipboard
    .writeText(text)
    .then(() => toast.success(label))
    .catch(() => toast.error('复制失败，请手动复制'))
}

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

export function PortalPage() {
  const qc = useQueryClient()
  const meQ = usePortalMe(true)
  const logoutMut = usePortalLogout()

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

  const isAuthed = Boolean(meQ.data?.user)
  const [tab, setTab] = useState<'overview' | 'security'>('overview')

  const overviewQ = usePortalOverview(isAuthed)
  const subQ = usePortalSubscription(isAuthed)
  const devicesQ = usePortalOnlineDevices(isAuthed)
  const sessionsQ = usePortalSessions(isAuthed && tab === 'security')

  const resetSubMut = usePortalResetSubToken()
  const changePwdMut = usePortalChangePassword()
  const delSessMut = usePortalDeleteSession()
  const revokeOthersMut = usePortalRevokeOtherSessions()
  const totpSetupMut = usePortalTOTPSetup()
  const totpConfirmMut = usePortalTOTPConfirm()
  const totpDisableMut = usePortalTOTPDisable()

  const [selectedTarget, setSelectedTarget] = useState<string>('')
  const [qrOpen, setQrOpen] = useState(false)
  const [resetOpen, setResetOpen] = useState(false)
  const [resetPwd, setResetPwd] = useState('')

  const [oldPwd, setOldPwd] = useState('')
  const [newPwd, setNewPwd] = useState('')
  const [confirmPwd, setConfirmPwd] = useState('')

  const [totpPwd, setTotpPwd] = useState('')
  const [totpSetupData, setTotpSetupData] = useState<{ secret: string; otpauth_uri: string } | null>(
    null,
  )
  const [totpCode, setTotpCode] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null)
  const [disableCode, setDisableCode] = useState('')

  const sub = subQ.data
  const activeSubURL = useMemo(() => {
    if (!sub) return ''
    if (!selectedTarget) return sub.url
    return sub.targets.find((t) => t.name === selectedTarget)?.url ?? sub.url
  }, [sub, selectedTarget])

  if (meQ.isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center text-[13px] text-muted-foreground">
        正在加载用户门户...
      </div>
    )
  }

  if (!isAuthed || !meQ.data?.user) {
    return <PortalLoginPage onSuccess={() => void meQ.refetch()} />
  }

  const user = meQ.data.user
  const overview = overviewQ.data

  const dailyPoints = overview?.daily_30d ?? []
  const maxDailyTotal = dailyPoints.reduce((m, p) => Math.max(m, p.up + p.down), 1)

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

  const handleChangePwd = async (e: React.FormEvent) => {
    e.preventDefault()
    if (newPwd.length < 8) {
      toast.error('新密码至少 8 位')
      return
    }
    if (newPwd !== confirmPwd) {
      toast.error('两次输入的新密码不一致')
      return
    }
    try {
      await changePwdMut.mutateAsync({ old_password: oldPwd, new_password: newPwd })
      setOldPwd('')
      setNewPwd('')
      setConfirmPwd('')
      toast.success('密码已修改，其他设备会话已注销')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '修改密码失败')
    }
  }

  const handleStartTOTP = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      const res = await totpSetupMut.mutateAsync(totpPwd)
      setTotpSetupData(res)
      setTotpPwd('')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '验证密码失败')
    }
  }

  const handleConfirmTOTP = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      const res = await totpConfirmMut.mutateAsync(totpCode.trim())
      setTotpSetupData(null)
      setTotpCode('')
      setRecoveryCodes(res.recovery_codes)
      toast.success('已开启两步验证，请妥善保存恢复码')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '验证码不正确')
    }
  }

  const handleDisableTOTP = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await totpDisableMut.mutateAsync({ password: totpPwd, code: disableCode.trim() })
      setTotpPwd('')
      setDisableCode('')
      toast.success('已关闭两步验证')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '关闭两步验证失败')
    }
  }

  const remainingTotal =
    overview && !overview.unlimited && overview.total_quota > 0
      ? Math.max(0, overview.total_quota - overview.total_used)
      : null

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
        {tab === 'overview' ? (
          <>
            {/* KPI 概览 */}
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              <Card>
                <CardContent className="pt-4">
                  <div className="text-[12px] text-muted-foreground">已用套餐流量</div>
                  <div className="mt-1 tabular-mono text-[18px] font-bold">
                    {overviewQ.isLoading ? <Skeleton className="h-6 w-20" /> : fmtBytes(overview?.total_used ?? 0)}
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

            {/* 套餐详情 */}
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
                          className="flex flex-col gap-2 rounded-[9px] border border-border bg-muted/20 p-3.5"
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
                            {p.next_reset_at > 0 && (
                              <span>下次重置：{fmtTime(p.next_reset_at)}</span>
                            )}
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

            {/* 订阅链接 */}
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
                      <Button
                        size="sm"
                        onClick={() => copyText(activeSubURL, '订阅链接已复制')}
                      >
                        <Copy className="size-3.5" />
                        复制链接
                      </Button>
                    </div>
                  </>
                ) : null}
              </CardContent>
            </Card>

            {/* 近 30 天用量趋势 & 在线设备 */}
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
          </>
        ) : (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* 修改密码 */}
            <Card>
              <CardHeader>
                <div className="flex items-center gap-2">
                  <KeyRound className="size-4 text-muted-foreground" />
                  <CardTitle>修改密码</CardTitle>
                </div>
                <CardDescription>修改密码后将自动注销其他设备的登录会话</CardDescription>
              </CardHeader>
              <CardContent>
                <form onSubmit={(e) => void handleChangePwd(e)} className="flex flex-col gap-3">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="p-old-pwd">当前密码</Label>
                    <Input
                      id="p-old-pwd"
                      type="password"
                      value={oldPwd}
                      onChange={(e) => setOldPwd(e.target.value)}
                      required
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="p-new-pwd">新密码（至少 8 位）</Label>
                    <Input
                      id="p-new-pwd"
                      type="password"
                      value={newPwd}
                      onChange={(e) => setNewPwd(e.target.value)}
                      required
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="p-confirm-pwd">确认新密码</Label>
                    <Input
                      id="p-confirm-pwd"
                      type="password"
                      value={confirmPwd}
                      onChange={(e) => setConfirmPwd(e.target.value)}
                      required
                    />
                  </div>
                  <Button type="submit" disabled={changePwdMut.isPending} className="self-start">
                    更新密码
                  </Button>
                </form>
              </CardContent>
            </Card>

            {/* 两步验证 TOTP */}
            <Card>
              <CardHeader>
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Shield className="size-4 text-muted-foreground" />
                    <CardTitle>两步验证（TOTP）</CardTitle>
                  </div>
                  <Badge variant={user.totp_enabled ? 'success' : 'default'}>
                    {user.totp_enabled ? '已开启' : '未开启'}
                  </Badge>
                </div>
                <CardDescription>可选开启验证器应用保护账号安全</CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                {recoveryCodes && (
                  <div className="rounded-[8px] border border-warning-border bg-warning-soft p-3 text-[12px]">
                    <div className="font-semibold">一次性恢复码（仅显示一次，请妥善保存）：</div>
                    <div className="mt-2 grid grid-cols-2 gap-1 tabular-mono">
                      {recoveryCodes.map((c) => (
                        <span key={c}>{c}</span>
                      ))}
                    </div>
                  </div>
                )}

                {!user.totp_enabled && !totpSetupData && (
                  <form onSubmit={(e) => void handleStartTOTP(e)} className="flex flex-col gap-2.5">
                    <Label htmlFor="p-totp-pwd">输入当前密码以开启 TOTP</Label>
                    <Input
                      id="p-totp-pwd"
                      type="password"
                      value={totpPwd}
                      onChange={(e) => setTotpPwd(e.target.value)}
                      required
                    />
                    <Button type="submit" size="sm" disabled={totpSetupMut.isPending} className="self-start">
                      开始绑定
                    </Button>
                  </form>
                )}

                {!user.totp_enabled && totpSetupData && (
                  <form onSubmit={(e) => void handleConfirmTOTP(e)} className="flex flex-col gap-3">
                    <div className="flex justify-center">
                      <PortalQRCode value={totpSetupData.otpauth_uri} size={170} />
                    </div>
                    <div className="text-[12px] text-muted-foreground">
                      手动密钥：<code className="break-all tabular-mono">{totpSetupData.secret}</code>
                    </div>
                    <Input
                      className="tabular-mono"
                      placeholder="输入 6 位验证码"
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value)}
                      required
                    />
                    <div className="flex gap-2">
                      <Button type="button" size="sm" variant="outline" onClick={() => setTotpSetupData(null)}>
                        取消
                      </Button>
                      <Button type="submit" size="sm" disabled={totpConfirmMut.isPending}>
                        确认开启
                      </Button>
                    </div>
                  </form>
                )}

                {user.totp_enabled && (
                  <form onSubmit={(e) => void handleDisableTOTP(e)} className="flex flex-col gap-2.5">
                    <Input
                      type="password"
                      placeholder="当前密码"
                      value={totpPwd}
                      onChange={(e) => setTotpPwd(e.target.value)}
                      required
                    />
                    <Input
                      className="tabular-mono"
                      placeholder="6 位验证码或恢复码"
                      value={disableCode}
                      onChange={(e) => setDisableCode(e.target.value)}
                      required
                    />
                    <Button
                      type="submit"
                      size="sm"
                      variant="destructive"
                      disabled={totpDisableMut.isPending}
                      className="self-start"
                    >
                      关闭两步验证
                    </Button>
                  </form>
                )}
              </CardContent>
            </Card>

            {/* 登录会话 */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <CardTitle>登录会话管理</CardTitle>
                    <CardDescription>查看并下线其他设备的登录会话</CardDescription>
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={revokeOthersMut.isPending}
                    onClick={() =>
                      void revokeOthersMut
                        .mutateAsync()
                        .then(() => toast.success('已注销其他设备的会话'))
                        .catch(() => toast.error('操作失败'))
                    }
                  >
                    注销其他所有会话
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                {sessionsQ.isLoading ? (
                  <Skeleton className="h-20 w-full" />
                ) : (
                  <div className="flex flex-col gap-2">
                    {(sessionsQ.data?.sessions ?? []).map((s) => (
                      <div
                        key={s.id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border px-3 py-2 text-[12px]"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="tabular-mono font-medium">{s.ip || '未知 IP'}</span>
                            {s.current && <Badge variant="info">当前设备</Badge>}
                          </div>
                          <div className="truncate text-muted-foreground">
                            最近活跃：{fmtTime(s.last_seen_at)} · {s.user_agent || '未知客户端'}
                          </div>
                        </div>
                        {!s.current && (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={delSessMut.isPending}
                            onClick={() =>
                              void delSessMut
                                .mutateAsync(s.id)
                                .then(() => toast.success('已注销该会话'))
                                .catch(() => toast.error('操作失败'))
                            }
                          >
                            <Trash2 className="size-3.5" />
                            下线
                          </Button>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        )}
      </main>

      {/* 二维码弹窗 */}
      <Dialog
        open={qrOpen}
        onOpenChange={setQrOpen}
        title="订阅二维码"
        description="使用代理客户端扫描下方二维码导入订阅"
        footer={
          <Button size="sm" onClick={() => setQrOpen(false)}>
            关闭
          </Button>
        }
      >
        <div className="flex justify-center py-2">
          {activeSubURL && <PortalQRCode value={activeSubURL} size={220} />}
        </div>
      </Dialog>

      {/* 重置订阅令牌弹窗（需密码确认） */}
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
    </div>
  )
}
