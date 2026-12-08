import { useEffect, useMemo, useState } from 'react'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { AlertTriangle, LogOut } from 'lucide-react'
import { toast } from 'sonner'
import { useChangePassword, useMe } from '@/api/auth'
import { ApiError } from '@/api/http'
import { useSettings, useUpdateSettings } from '@/api/settings'
import {
  useRevokeOtherSessions,
  useRevokeSession,
  useSessions,
  type SessionItem,
} from '@/api/sessions'
import { zodResolver } from '@/lib/form'
import { fmtTime } from '@/lib/format'
import { isPrivateOrLoopbackIP } from '@/lib/nodeAddress'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { BackupSection } from '@/components/settings/BackupSection'
import { AccountSecuritySection } from '@/components/settings/AccountSecuritySection'
import { ProbeSettingsSection } from '@/components/settings/ProbeSettingsSection'
import { IpGeoSection } from '@/components/settings/IpGeoSection'
import { AgentReleaseSection } from '@/components/settings/AgentReleaseSection'
import { AboutSection } from '@/components/settings/AboutSection'
import { SubSecuritySection } from '@/components/settings/SubSecuritySection'

const COMMON_TIMEZONES = [
  'Asia/Shanghai',
  'Asia/Tokyo',
  'Asia/Hong_Kong',
  'Asia/Singapore',
  'UTC',
  'America/Los_Angeles',
  'America/New_York',
  'Europe/London',
  'Europe/Berlin',
]

const DOCKER_TRUSTED_PROXIES = ['172.16.0.0/12', '192.168.0.0/16', '10.0.0.0/8'] as const

// Cloudflare 官方公布的边缘节点 IP 段
// 来源：https://www.cloudflare.com/ips-v4 与 https://www.cloudflare.com/ips-v6（核对日期：2026-12-08）
const CLOUDFLARE_TRUSTED_PROXIES = [
  // IPv4
  '173.245.48.0/20',
  '103.21.244.0/22',
  '103.22.200.0/22',
  '103.31.4.0/22',
  '141.101.64.0/18',
  '108.162.192.0/18',
  '190.93.240.0/20',
  '188.114.96.0/20',
  '197.234.240.0/22',
  '198.41.128.0/17',
  '162.158.0.0/15',
  '104.16.0.0/13',
  '104.24.0.0/14',
  '172.64.0.0/13',
  '131.0.72.0/22',
  // IPv6
  '2400:cb00::/32',
  '2606:4700::/32',
  '2803:f800::/32',
  '2405:b500::/32',
  '2405:8100::/32',
  '2a06:98c0::/29',
  '2c0f:f248::/32',
] as const

function isValidOptionalHTTPURL(raw: string): boolean {
  const s = raw.trim()
  if (!s) return true
  try {
    const u = new URL(s)
    return (u.protocol === 'http:' || u.protocol === 'https:') && Boolean(u.host)
  } catch {
    return false
  }
}

const settingsFormSchema = z.object({
  panel_url: z
    .string()
    .trim()
    .refine(isValidOptionalHTTPURL, '必须是有效的 http:// 或 https:// 地址'),
  sub_url: z
    .string()
    .trim()
    .refine(isValidOptionalHTTPURL, '必须是有效的 http:// 或 https:// 地址'),
  trusted_proxies_text: z.string(),
  timezone: z
    .string()
    .trim()
    .min(1, '请选择时区')
    .refine((v) => v !== 'Local', '不能使用 Local，请选择标准 IANA 时区'),
  sub_show_plan_info: z.boolean(),
})

type SettingsFormValues = z.infer<typeof settingsFormSchema>

const passwordSchema = z
  .object({
    old_password: z.string().min(1, '请输入当前密码'),
    new_password: z.string().min(8, '新密码至少 8 位'),
    confirm_password: z.string().min(1, '请再次输入新密码'),
    code: z.string().optional(),
  })
  .refine((v) => v.new_password === v.confirm_password, {
    path: ['confirm_password'],
    message: '两次输入的新密码不一致',
  })

type PasswordFormValues = z.infer<typeof passwordSchema>

function parseTrustedProxies(raw: string): string[] {
  return raw
    .split(/[,\n]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

export function SettingsPage() {
  const [restartNotice, setRestartNotice] = useState(false)
  const [revokingSession, setRevokingSession] = useState<SessionItem | null>(null)
  const [revokeOthersOpen, setRevokeOthersOpen] = useState(false)

  const meQ = useMe(true)
  const totpEnabled = Boolean(meQ.data?.totp_enabled)
  const settingsQ = useSettings()
  const updateSettingsMut = useUpdateSettings()
  const sessionsQ = useSessions()
  const revokeSessionMut = useRevokeSession()
  const revokeOthersMut = useRevokeOtherSessions()
  const changePwd = useChangePassword()

  const settingsForm = useForm<SettingsFormValues>({
    resolver: zodResolver(settingsFormSchema),
    defaultValues: {
      panel_url: '',
      sub_url: '',
      trusted_proxies_text: '',
      timezone: 'Asia/Shanghai',
      sub_show_plan_info: false,
    },
  })

  useEffect(() => {
    if (settingsQ.data) {
      settingsForm.reset({
        panel_url: settingsQ.data.panel_url,
        sub_url: settingsQ.data.sub_url,
        trusted_proxies_text: settingsQ.data.trusted_proxies.join(', '),
        timezone: settingsQ.data.timezone || 'Asia/Shanghai',
        sub_show_plan_info: Boolean(settingsQ.data.sub_show_plan_info),
      })
    }
  }, [settingsQ.data, settingsForm])

  const timezoneVal = settingsForm.watch('timezone')
  const subShowPlanInfoVal = settingsForm.watch('sub_show_plan_info')
  const timezoneOptions = useMemo(() => {
    const list = new Set(COMMON_TIMEZONES)
    if (timezoneVal) list.add(timezoneVal)
    return Array.from(list).map((tz) => ({ value: tz, label: tz }))
  }, [timezoneVal])

  const pwdForm = useForm<PasswordFormValues>({
    resolver: zodResolver(passwordSchema),
    defaultValues: { old_password: '', new_password: '', confirm_password: '', code: '' },
  })

  const onSaveSettings = async (values: SettingsFormValues) => {
    try {
      const res = await updateSettingsMut.mutateAsync({
        panel_url: values.panel_url,
        sub_url: values.sub_url,
        trusted_proxies: parseTrustedProxies(values.trusted_proxies_text),
        timezone: values.timezone,
        sub_show_plan_info: values.sub_show_plan_info,
      })
      if (res.restart_required) {
        setRestartNotice(true)
        toast.warning('设置已保存，可信反代需要重启主控后生效')
      } else {
        setRestartNotice(false)
        toast.success('系统设置已保存')
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '保存设置失败')
    }
  }

  const onSubmitPassword = async (values: PasswordFormValues) => {
    if (totpEnabled && !values.code?.trim()) {
      pwdForm.setError('code', { message: '已启用两步验证，请输入验证码或恢复码' })
      return
    }
    try {
      await changePwd.mutateAsync({
        oldPassword: values.old_password,
        newPassword: values.new_password,
        code: totpEnabled ? values.code?.trim() : undefined,
      })
      toast.success('管理员密码已更新，其他设备的登录会话已注销')
      pwdForm.reset()
      void sessionsQ.refetch()
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'invalid_password') {
          pwdForm.setError('old_password', { message: '当前密码不正确' })
          return
        }
        if (err.code === 'weak_password') {
          pwdForm.setError('new_password', { message: '新密码至少 8 位' })
          return
        }
        if (err.code === 'password_too_long') {
          pwdForm.setError('new_password', { message: '密码长度超过限制' })
          return
        }
        if (err.code === 'invalid_totp') {
          pwdForm.setError('code', { message: '验证码或恢复码不正确' })
          return
        }
        if (err.code === 'account_locked') {
          toast.error('账号已临时锁定，请稍后再试')
          return
        }
        if (err.code === 'rate_limited' || err.status === 429) {
          toast.error('操作过于频繁，请稍后再试')
          return
        }
        toast.error(err.message)
      } else {
        toast.error('修改密码失败')
      }
    }
  }

  const handleConfirmRevokeOne = async () => {
    if (!revokingSession) return
    try {
      await revokeSessionMut.mutateAsync(revokingSession.id)
      toast.success('已注销该登录会话')
      setRevokingSession(null)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '注销会话失败')
    }
  }

  const handleConfirmRevokeOthers = async () => {
    try {
      await revokeOthersMut.mutateAsync()
      toast.success('已注销除当前设备外的所有会话')
      setRevokeOthersOpen(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '批量注销会话失败')
    }
  }

  const sessions = sessionsQ.data?.sessions ?? []
  const otherSessionCount = sessions.filter((s) => !s.current).length
  const currentSession = sessions.find((s) => s.current)
  const savedTrustedProxies = settingsQ.data?.trusted_proxies ?? []
  const showRealIPHint = Boolean(
    currentSession?.ip &&
      isPrivateOrLoopbackIP(currentSession.ip) &&
      savedTrustedProxies.length === 0,
  )

  const appendTrustedProxies = (cidrs: readonly string[], label: string) => {
    const existing = parseTrustedProxies(settingsForm.getValues('trusted_proxies_text'))
    const seen = new Set(existing)
    let added = 0
    for (const cidr of cidrs) {
      if (!seen.has(cidr)) {
        seen.add(cidr)
        existing.push(cidr)
        added++
      }
    }
    settingsForm.setValue('trusted_proxies_text', existing.join(', '), { shouldDirty: true })
    if (added > 0) {
      toast.info(`已追加 ${added} 条${label}，请点击「保存设置」并重启主控后生效`)
    } else {
      toast.info(`${label}已全部包含在当前列表中`)
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <div>
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">系统设置</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">
          主控基础参数、反代信任与管理员安全配置
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* 基础与网络地址 */}
        <Card>
          <CardHeader>
            <div>
              <CardTitle>基础与网络地址</CardTitle>
              <CardDescription>配置面板公开地址、订阅域名、可信反代 CIDR 与统计时区</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            {settingsQ.isLoading ? (
              <div className="flex flex-col gap-3.5">
                {[0, 1, 2, 3].map((i) => (
                  <Skeleton key={i} className="h-10 w-full" />
                ))}
              </div>
            ) : settingsQ.isError ? (
              <ErrorState
                title="加载系统设置失败"
                message={settingsQ.error instanceof Error ? settingsQ.error.message : '请稍后重试'}
                onRetry={() => void settingsQ.refetch()}
              />
            ) : (
              <form
                onSubmit={settingsForm.handleSubmit(onSaveSettings)}
                className="flex flex-col gap-3.5"
              >
                {restartNotice && (
                  <div className="flex items-start gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-2.5 text-[12px] text-warning">
                    <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                    <span>可信反代需要重启主控后生效。</span>
                  </div>
                )}

                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="s-panel-url">面板公开地址</Label>
                  <Input
                    id="s-panel-url"
                    className="tabular-mono"
                    placeholder="https://panel.example.com"
                    {...settingsForm.register('panel_url')}
                  />
                  <span className="text-[12px] text-muted-foreground">
                    用于生成 Agent 一键安装脚本下载地址
                  </span>
                  {settingsForm.formState.errors.panel_url && (
                    <p className="text-[12px] text-destructive">
                      {settingsForm.formState.errors.panel_url.message}
                    </p>
                  )}
                </div>

                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="s-sub-url">订阅地址</Label>
                  <Input
                    id="s-sub-url"
                    className="tabular-mono"
                    placeholder="https://sub.example.com"
                    {...settingsForm.register('sub_url')}
                  />
                  <span className="text-[12px] text-muted-foreground">
                    可配置为独立域名，仅反代 /sub/ 路径；留空则沿用面板地址
                  </span>
                  {settingsForm.formState.errors.sub_url && (
                    <p className="text-[12px] text-destructive">
                      {settingsForm.formState.errors.sub_url.message}
                    </p>
                  )}
                </div>

                <div className="flex flex-col gap-1.5">
                  {showRealIPHint && currentSession && (
                    <div className="flex items-start gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-2 text-[12px] text-warning-ink">
                      <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                      <div>
                        当前会话记录的 IP 为内网/回环地址（
                        <span className="tabular-mono font-semibold">{currentSession.ip}</span>
                        ），且尚未配置可信反代，导致审计日志、登录会话与登录限流均按该内网 IP 统计。
                        若经宿主机反代/Docker 网关接入请添加 Docker 网段；若前端经过 Cloudflare，请同时添加
                        Docker 网段与 Cloudflare IP 段，保存后重启主控生效。
                      </div>
                    </div>
                  )}
                  <Label htmlFor="s-trusted-proxies">可信反代地址（CIDR，逗号分隔）</Label>
                  <Input
                    id="s-trusted-proxies"
                    className="tabular-mono"
                    placeholder="127.0.0.1/32, ::1/128"
                    {...settingsForm.register('trusted_proxies_text')}
                  />
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      onClick={() => appendTrustedProxies(DOCKER_TRUSTED_PROXIES, 'Docker 网段')}
                    >
                      添加 Docker 网段
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      onClick={() =>
                        appendTrustedProxies(CLOUDFLARE_TRUSTED_PROXIES, 'Cloudflare IP 段')
                      }
                    >
                      添加 Cloudflare IP 段
                    </Button>
                  </div>
                  <span className="text-[12px] text-muted-foreground">
                    仅来自该网段的反代请求才采信 X-Real-IP / X-Forwarded-For；修改后需重启主控
                  </span>
                </div>

                <div className="flex flex-col gap-1.5">
                  <Label>时区</Label>
                  <Select
                    value={timezoneVal}
                    onChange={(v) => settingsForm.setValue('timezone', v, { shouldValidate: true })}
                    options={timezoneOptions}
                    ariaLabel="选择时区"
                    className="w-full"
                  />
                  {settingsForm.formState.errors.timezone && (
                    <p className="text-[12px] text-destructive">
                      {settingsForm.formState.errors.timezone.message}
                    </p>
                  )}
                </div>

                <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/40 px-3 py-2.5">
                  <div className="min-w-0">
                    <div className="text-[13px] font-semibold text-foreground">
                      订阅追加剩余流量与到期信息节点
                    </div>
                    <div className="text-[12px] text-muted-foreground">
                      开启后在 Clash / sing-box / Surge 等客户端订阅中自动追加套餐剩余流量与到期日提示节点
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={subShowPlanInfoVal}
                    onClick={() =>
                      settingsForm.setValue('sub_show_plan_info', !subShowPlanInfoVal, {
                        shouldDirty: true,
                      })
                    }
                    className={cn(
                      'relative inline-flex h-[22px] w-[38px] shrink-0 cursor-pointer items-center rounded-full transition-colors',
                      subShowPlanInfoVal ? 'bg-primary' : 'bg-border-strong',
                    )}
                  >
                    <span
                      className={cn(
                        'inline-block size-4 rounded-full bg-white shadow transition-transform',
                        subShowPlanInfoVal ? 'translate-x-[19px]' : 'translate-x-[3px]',
                      )}
                    />
                  </button>
                </div>

                <div className="pt-1">
                  <Button type="submit" variant="default" disabled={updateSettingsMut.isPending}>
                    {updateSettingsMut.isPending ? '保存中...' : '保存设置'}
                  </Button>
                </div>
              </form>
            )}
          </CardContent>
        </Card>

        <div className="flex flex-col gap-4">
          {/* 修改管理员密码 */}
          <Card>
            <CardHeader>
              <div>
                <CardTitle>修改管理员密码</CardTitle>
                <CardDescription>修改成功后，除当前浏览器外的其他登录会话将自动失效</CardDescription>
              </div>
            </CardHeader>
            <CardContent>
              <form
                onSubmit={pwdForm.handleSubmit(onSubmitPassword)}
                className="flex flex-col gap-3.5"
              >
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="set-old-pwd">当前密码</Label>
                  <Input
                    id="set-old-pwd"
                    type="password"
                    autoComplete="current-password"
                    {...pwdForm.register('old_password')}
                  />
                  {pwdForm.formState.errors.old_password && (
                    <p className="text-[12px] text-destructive">
                      {pwdForm.formState.errors.old_password.message}
                    </p>
                  )}
                </div>

                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="set-new-pwd">新密码（至少 8 位）</Label>
                  <Input
                    id="set-new-pwd"
                    type="password"
                    autoComplete="new-password"
                    {...pwdForm.register('new_password')}
                  />
                  {pwdForm.formState.errors.new_password && (
                    <p className="text-[12px] text-destructive">
                      {pwdForm.formState.errors.new_password.message}
                    </p>
                  )}
                </div>

                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="set-confirm-pwd">确认新密码</Label>
                  <Input
                    id="set-confirm-pwd"
                    type="password"
                    autoComplete="new-password"
                    {...pwdForm.register('confirm_password')}
                  />
                  {pwdForm.formState.errors.confirm_password && (
                    <p className="text-[12px] text-destructive">
                      {pwdForm.formState.errors.confirm_password.message}
                    </p>
                  )}
                </div>

                {totpEnabled && (
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="set-pwd-totp">两步验证码或恢复码</Label>
                    <Input
                      id="set-pwd-totp"
                      inputMode="text"
                      autoComplete="one-time-code"
                      placeholder="6 位验证码或 XXXX-XXXX 恢复码"
                      className="tabular-mono"
                      {...pwdForm.register('code')}
                    />
                    {pwdForm.formState.errors.code && (
                      <p className="text-[12px] text-destructive">
                        {pwdForm.formState.errors.code.message}
                      </p>
                    )}
                  </div>
                )}

                <div className="pt-1">
                  <Button type="submit" variant="outline" disabled={changePwd.isPending}>
                    {changePwd.isPending ? '保存中...' : '更新密码'}
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>

          {/* 当前登录会话 */}
          <Card>
            <CardHeader>
              <div>
                <CardTitle>当前登录会话（{sessions.length}）</CardTitle>
                <CardDescription>查看并管理当前管理员的活跃登录会话</CardDescription>
              </div>
              {otherSessionCount > 0 && (
                <Button
                  variant="destructive-outline"
                  size="xs"
                  onClick={() => setRevokeOthersOpen(true)}
                >
                  <LogOut />
                  注销其他所有会话
                </Button>
              )}
            </CardHeader>
            <CardContent>
              {sessionsQ.isLoading ? (
                <div className="flex flex-col gap-2.5">
                  {[0, 1].map((i) => (
                    <Skeleton key={i} className="h-14 w-full" />
                  ))}
                </div>
              ) : sessionsQ.isError ? (
                <ErrorState
                  title="加载登录会话失败"
                  message={sessionsQ.error instanceof Error ? sessionsQ.error.message : '请稍后重试'}
                  onRetry={() => void sessionsQ.refetch()}
                />
              ) : sessions.length === 0 ? (
                <div className="py-6 text-center text-[13px] text-muted-foreground">暂无活跃会话</div>
              ) : (
                <div className="flex flex-col gap-2.5">
                  {sessions.map((s) => (
                    <div
                      key={s.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-muted/30 px-3 py-2.5"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className="truncate text-[13px] font-semibold text-foreground"
                            title={s.user_agent || '未知客户端'}
                          >
                            {s.user_agent || '未知客户端'}
                          </span>
                          {s.current && <Badge variant="success">当前会话</Badge>}
                        </div>
                        <div className="tabular-mono mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11.5px] text-muted-foreground">
                          <span>IP {s.ip || '—'}</span>
                          <span>·</span>
                          <span>创建 {fmtTime(s.created_at, 'full')}</span>
                          <span>·</span>
                          <span>过期 {fmtTime(s.expires_at, 'full')}</span>
                        </div>
                      </div>
                      {!s.current && (
                        <Button
                          variant="destructive-outline"
                          size="xs"
                          onClick={() => setRevokingSession(s)}
                        >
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
      </div>

      <AccountSecuritySection />

      <SubSecuritySection />

      <ProbeSettingsSection />

      <IpGeoSection />

      <AgentReleaseSection />

      <BackupSection />

      <AboutSection />

      <ConfirmDialog
        open={revokingSession !== null}
        onOpenChange={(v) => {
          if (!v) setRevokingSession(null)
        }}
        title="注销登录会话"
        description={
          revokingSession
            ? `会话（ID ${revokingSession.id}，IP ${revokingSession.ip || '未知'}）将立即失效，该设备需要重新登录。`
            : ''
        }
        confirmLabel="确认下线"
        destructive
        loading={revokeSessionMut.isPending}
        onConfirm={() => void handleConfirmRevokeOne()}
      />

      <ConfirmDialog
        open={revokeOthersOpen}
        onOpenChange={setRevokeOthersOpen}
        title="注销其他所有会话"
        description={`将立即注销除当前浏览器外的其余 ${otherSessionCount} 个活跃登录会话。`}
        confirmLabel="确认注销"
        destructive
        loading={revokeOthersMut.isPending}
        onConfirm={() => void handleConfirmRevokeOthers()}
      />
    </div>
  )
}
