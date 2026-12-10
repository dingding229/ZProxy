import { Suspense, lazy, useEffect, useMemo, useState } from 'react'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { AlertTriangle, ChevronDown, ChevronRight, LogOut } from 'lucide-react'
import { toast } from 'sonner'
import { useChangePassword, useMe } from '@/api/auth'
import { ApiError, getBasePath, joinPaths } from '@/api/http'
import { useSettings, useUpdateSettings } from '@/api/settings'
import {
  useRevokeOtherSessions,
  useRevokeSession,
  useSessions,
  type SessionItem,
} from '@/api/sessions'
import { zodResolver } from '@/lib/form'
import { fmtBytes, fmtTime } from '@/lib/format'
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

const RESERVED_ADMIN_PATHS = new Set([
  '/api',
  '/sub',
  '/dl',
  '/ws',
  '/assets',
  '/healthz',
  '/portal',
  '/login',
])

function normalizeAdminPath(raw: string): string {
  const s = raw.trim()
  if (!s || s === '/') return '/'
  return s.replace(/\/+$/, '')
}

function isValidAdminPath(raw: string): boolean {
  const v = normalizeAdminPath(raw)
  if (v === '/') return true
  if (!/^\/[A-Za-z0-9_-]{4,64}$/.test(v)) return false
  return !RESERVED_ADMIN_PATHS.has(v.toLowerCase())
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
  admin_path: z
    .string()
    .trim()
    .refine(
      isValidAdminPath,
      '必须为 / 或 / 后接 4–64 位字母、数字、_ 或 -，且不能使用保留路径',
    ),
  trusted_proxies_text: z.string(),
  trusted_proxies_auto: z.boolean(),
  timezone: z
    .string()
    .trim()
    .min(1, '请选择时区')
    .refine((v) => v !== 'Local', '不能使用 Local，请选择标准 IANA 时区'),
  sub_show_plan_info: z.boolean(),
  sub_name_template_direct: z.string(),
  sub_name_template_relay: z.string(),
  access_log_keep_days: z.coerce
    .number()
    .int('须为整数')
    .min(1, '最少保留 1 天')
    .max(90, '最多保留 90 天'),
  config_history_max_per_object: z.coerce
    .number()
    .int('须为整数')
    .min(10, '至少保留 10 条')
    .max(1000, '最多保留 1000 条'),
  config_history_max_days: z.coerce
    .number()
    .int('须为整数')
    .min(7, '最少保留 7 天')
    .max(3650, '最多保留 3650 天'),
  sub_leak_window_hours: z.coerce
    .number()
    .int('须为整数')
    .min(1, '最少 1 小时')
    .max(720, '最多 720 小时'),
  sub_leak_ip_threshold: z.coerce
    .number()
    .int('须为整数')
    .min(1, '至少 1 个 IP')
    .max(1000, '最多 1000 个 IP'),
  sub_leak_country_threshold: z.coerce
    .number()
    .int('须为整数')
    .min(1, '至少 1 个国家')
    .max(100, '最多 100 个国家'),
  online_ip_window_sec: z.coerce
    .number()
    .int('须为整数')
    .min(60, '最少 60 秒')
    .max(3600, '最多 3600 秒'),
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
  const [pendingAdminPathSubmit, setPendingAdminPathSubmit] = useState<SettingsFormValues | null>(
    null,
  )

  const meQ = useMe(true)
  const totpEnabled = Boolean(meQ.data?.totp_enabled)
  const settingsQ = useSettings()
  const updateSettingsMut = useUpdateSettings()
  const sessionsQ = useSessions()
  const revokeSessionMut = useRevokeSession()
  const revokeOthersMut = useRevokeOtherSessions()
  const changePwd = useChangePassword()

  const [showDetectedProxies, setShowDetectedProxies] = useState(false)
  const [showCfCidrs, setShowCfCidrs] = useState(false)

  const settingsForm = useForm<SettingsFormValues>({
    resolver: zodResolver(settingsFormSchema),
    defaultValues: {
      panel_url: '',
      sub_url: '',
      admin_path: '/',
      trusted_proxies_text: '',
      trusted_proxies_auto: true,
      timezone: 'Asia/Shanghai',
      sub_show_plan_info: false,
      sub_name_template_direct: '',
      sub_name_template_relay: '',
      access_log_keep_days: 7,
      config_history_max_per_object: 100,
      config_history_max_days: 180,
      sub_leak_window_hours: 24,
      sub_leak_ip_threshold: 5,
      sub_leak_country_threshold: 3,
      online_ip_window_sec: 300,
    },
  })

  useEffect(() => {
    if (settingsQ.data) {
      settingsForm.reset({
        panel_url: settingsQ.data.panel_url,
        sub_url: settingsQ.data.sub_url,
        admin_path: settingsQ.data.admin_path || '/',
        trusted_proxies_text: settingsQ.data.trusted_proxies.join(', '),
        trusted_proxies_auto: settingsQ.data.trusted_proxies_auto ?? true,
        timezone: settingsQ.data.timezone || 'Asia/Shanghai',
        sub_show_plan_info: Boolean(settingsQ.data.sub_show_plan_info),
        sub_name_template_direct: settingsQ.data.sub_name_template_direct ?? '',
        sub_name_template_relay: settingsQ.data.sub_name_template_relay ?? '',
        access_log_keep_days: settingsQ.data.access_log_keep_days ?? 7,
        config_history_max_per_object: settingsQ.data.config_history_max_per_object ?? 100,
        config_history_max_days: settingsQ.data.config_history_max_days ?? 180,
        sub_leak_window_hours: settingsQ.data.sub_leak_window_hours ?? 24,
        sub_leak_ip_threshold: settingsQ.data.sub_leak_ip_threshold ?? 5,
        sub_leak_country_threshold: settingsQ.data.sub_leak_country_threshold ?? 3,
        online_ip_window_sec: settingsQ.data.online_ip_window_sec ?? 300,
      })
    }
  }, [settingsQ.data, settingsForm])

  const timezoneVal = settingsForm.watch('timezone')
  const subShowPlanInfoVal = settingsForm.watch('sub_show_plan_info')
  const trustedProxiesAutoVal = settingsForm.watch('trusted_proxies_auto')
  const timezoneOptions = useMemo(() => {
    const list = new Set(COMMON_TIMEZONES)
    if (timezoneVal) list.add(timezoneVal)
    return Array.from(list).map((tz) => ({ value: tz, label: tz }))
  }, [timezoneVal])

  const pwdForm = useForm<PasswordFormValues>({
    resolver: zodResolver(passwordSchema),
    defaultValues: { old_password: '', new_password: '', confirm_password: '', code: '' },
  })

  const doSaveSettings = async (values: SettingsFormValues) => {
    const prevAdminPath = normalizeAdminPath(settingsQ.data?.admin_path || '/')
    const nextAdminPath = normalizeAdminPath(values.admin_path)
    const adminPathChanged = nextAdminPath !== prevAdminPath
    try {
      const res = await updateSettingsMut.mutateAsync({
        panel_url: values.panel_url,
        sub_url: values.sub_url,
        admin_path: nextAdminPath,
        trusted_proxies: parseTrustedProxies(values.trusted_proxies_text),
        trusted_proxies_auto: values.trusted_proxies_auto,
        timezone: values.timezone,
        sub_show_plan_info: values.sub_show_plan_info,
        sub_name_template_direct: values.sub_name_template_direct.trim(),
        sub_name_template_relay: values.sub_name_template_relay.trim(),
        access_log_keep_days: values.access_log_keep_days,
        config_history_max_per_object: values.config_history_max_per_object,
        config_history_max_days: values.config_history_max_days,
        sub_leak_window_hours: values.sub_leak_window_hours,
        sub_leak_ip_threshold: values.sub_leak_ip_threshold,
        sub_leak_country_threshold: values.sub_leak_country_threshold,
        online_ip_window_sec: values.online_ip_window_sec,
      })
      setPendingAdminPathSubmit(null)
      if (adminPathChanged) {
        const nextPrefix = joinPaths(getBasePath(), nextAdminPath)
        const target =
          nextPrefix === '/'
            ? `${window.location.origin}/login`
            : `${window.location.origin}${nextPrefix}/login`
        toast.success('后台路径已更新，正在跳转到新地址...')
        window.location.assign(target)
        return
      }
      if (res.restart_required) {
        setRestartNotice(true)
        toast.warning('设置已保存，部分变更需要重启主控后生效')
      } else {
        setRestartNotice(false)
        toast.success('系统设置已保存并立即生效')
      }
    } catch (err) {
      setPendingAdminPathSubmit(null)
      toast.error(err instanceof Error ? err.message : '保存设置失败')
    }
  }

  const onSaveSettings = async (values: SettingsFormValues) => {
    const prevAdminPath = normalizeAdminPath(settingsQ.data?.admin_path || '/')
    const nextAdminPath = normalizeAdminPath(values.admin_path)
    if (nextAdminPath !== prevAdminPath) {
      setPendingAdminPathSubmit(values)
      return
    }
    await doSaveSettings(values)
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
  const savedTrustedProxiesAuto = settingsQ.data?.trusted_proxies_auto ?? true
  const detectedProxies = settingsQ.data?.trusted_proxies_detected ?? []
  const detectedDocker = detectedProxies.filter((p) => p.source === 'docker')
  const detectedCF = detectedProxies.filter((p) => p.source === 'cloudflare')
  const showRealIPHint = Boolean(
    currentSession?.ip &&
      isPrivateOrLoopbackIP(currentSession.ip) &&
      !savedTrustedProxiesAuto &&
      savedTrustedProxies.length === 0,
  )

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
                    <span>部分设置变更需要重启主控后生效。</span>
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
                  <Label htmlFor="s-admin-path">管理后台路径</Label>
                  <Input
                    id="s-admin-path"
                    className="tabular-mono"
                    placeholder="/ 或 /my-admin-888"
                    {...settingsForm.register('admin_path')}
                  />
                  <span className="text-[12px] text-muted-foreground">
                    默认为 /；设为自定义路径后，旧路径与根路径将不再暴露后台入口（忘记时可用{' '}
                    <code className="tabular-mono">zproxy-master reset-admin-path</code> 恢复）
                  </span>
                  {settingsForm.formState.errors.admin_path && (
                    <p className="text-[12px] text-destructive">
                      {settingsForm.formState.errors.admin_path.message}
                    </p>
                  )}
                </div>

                <div className="flex flex-col gap-2.5 rounded-[9px] border border-border bg-muted/30 p-3">
                  {showRealIPHint && currentSession && (
                    <div className="flex items-start gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-2 text-[12px] text-warning-ink">
                      <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                      <div>
                        当前会话记录的 IP 为内网/回环地址（
                        <span className="tabular-mono font-semibold">{currentSession.ip}</span>
                        ），且自动识别已关闭、额外可信地址为空，导致审计日志、登录会话与登录限流均按该内网 IP 统计。
                        建议开启下方自动识别或填写实际反代网段，保存后立即生效。
                      </div>
                    </div>
                  )}

                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-[13px] font-semibold text-foreground">
                        自动识别 Docker 网段与 Cloudflare IP 段
                      </div>
                      <div className="text-[12px] text-muted-foreground">
                        开启后自动信任本机私有网卡子网（如容器网关）与 Cloudflare 官方边缘网段，保存后立即热生效
                      </div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={trustedProxiesAutoVal}
                      onClick={() =>
                        settingsForm.setValue('trusted_proxies_auto', !trustedProxiesAutoVal, {
                          shouldDirty: true,
                        })
                      }
                      className={cn(
                        'relative inline-flex h-[22px] w-[38px] shrink-0 cursor-pointer items-center rounded-full transition-colors',
                        trustedProxiesAutoVal ? 'bg-primary' : 'bg-border-strong',
                      )}
                    >
                      <span
                        className={cn(
                          'inline-block size-4 rounded-full bg-white shadow transition-transform',
                          trustedProxiesAutoVal ? 'translate-x-[19px]' : 'translate-x-[3px]',
                        )}
                      />
                    </button>
                  </div>

                  {trustedProxiesAutoVal && (
                    <div className="flex flex-col gap-2 border-t border-border/70 pt-2">
                      <button
                        type="button"
                        onClick={() => setShowDetectedProxies((v) => !v)}
                        className="inline-flex w-fit items-center gap-1 text-[12px] font-medium text-muted-foreground hover:text-foreground cursor-pointer"
                      >
                        {showDetectedProxies ? (
                          <ChevronDown className="size-3.5" />
                        ) : (
                          <ChevronRight className="size-3.5" />
                        )}
                        <span>
                          查看已自动识别网段（Docker {detectedDocker.length} 段 · Cloudflare 内置{' '}
                          {detectedCF.length} 段）
                        </span>
                      </button>

                      {showDetectedProxies && (
                        <div className="flex flex-col gap-2 rounded-[7px] border border-border bg-card px-3 py-2.5 text-[12px]">
                          <div className="flex flex-col gap-1">
                            <span className="font-medium text-foreground-secondary">
                              Docker / 本地私有网卡子网
                            </span>
                            {detectedDocker.length > 0 ? (
                              <div className="flex flex-wrap gap-1.5">
                                {detectedDocker.map((d) => (
                                  <span
                                    key={d.cidr}
                                    className="tabular-mono rounded-[5px] border border-border bg-muted px-2 py-0.5 text-[11.5px] text-foreground"
                                  >
                                    {d.cidr}
                                  </span>
                                ))}
                              </div>
                            ) : (
                              <span className="text-[11.5px] text-muted-foreground">
                                未检测到非回环私有网卡子网
                              </span>
                            )}
                          </div>

                          <div className="flex flex-col gap-1 border-t border-border/60 pt-2">
                            <button
                              type="button"
                              onClick={() => setShowCfCidrs((v) => !v)}
                              className="inline-flex w-fit items-center gap-1 font-medium text-foreground-secondary hover:text-foreground cursor-pointer"
                            >
                              {showCfCidrs ? (
                                <ChevronDown className="size-3.5" />
                              ) : (
                                <ChevronRight className="size-3.5" />
                              )}
                              <span>Cloudflare 官方回源网段（内置 {detectedCF.length} 段）</span>
                            </button>
                            {showCfCidrs && (
                              <div className="flex flex-wrap gap-1.5 pt-1">
                                {detectedCF.map((d) => (
                                  <span
                                    key={d.cidr}
                                    className="tabular-mono rounded-[5px] border border-border bg-muted px-2 py-0.5 text-[11px] text-muted-foreground"
                                  >
                                    {d.cidr}
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  <div className="flex flex-col gap-1.5 border-t border-border/70 pt-2.5">
                    <Label htmlFor="s-trusted-proxies">额外可信地址（CIDR，逗号分隔）</Label>
                    <Input
                      id="s-trusted-proxies"
                      className="tabular-mono"
                      placeholder="例如：203.0.113.10/32, 10.0.1.0/24（留空仅使用上方自动识别）"
                      {...settingsForm.register('trusted_proxies_text')}
                    />
                    <span className="text-[12px] text-muted-foreground">
                      用于补充其它自建反代/CDN 来源网段；仅可信来源的 X-Real-IP / X-Forwarded-For 会被采信，保存后立即生效
                    </span>
                  </div>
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

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="s-sub-tpl-direct">订阅直连节点名称模板</Label>
                    <Input
                      id="s-sub-tpl-direct"
                      className="tabular-mono"
                      placeholder="{name}"
                      {...settingsForm.register('sub_name_template_direct')}
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="s-sub-tpl-relay">订阅转发节点名称模板</Label>
                    <Input
                      id="s-sub-tpl-relay"
                      className="tabular-mono"
                      placeholder="{relay} → {name}"
                      {...settingsForm.register('sub_name_template_relay')}
                    />
                  </div>
                  <p className="text-[11px] text-muted-foreground sm:col-span-2">
                    可用占位符：
                    <code className="tabular-mono">{'{name}'}</code>（入站名称，含国旗）、
                    <code className="tabular-mono">{'{node}'}</code>（落地节点）、
                    <code className="tabular-mono">{'{protocol}'}</code>（协议）、
                    <code className="tabular-mono">{'{tag}'}</code>（入站标识）、
                    <code className="tabular-mono">{'{port}'}</code>（端口）、
                    <code className="tabular-mono">{'{relay}'}</code>（转发节点）。留空使用默认模板。
                  </p>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="s-access-log-days">访问日志保留天数（1–90 天）</Label>
                    <Input
                      id="s-access-log-days"
                      type="number"
                      min={1}
                      max={90}
                      className="tabular-mono max-w-[180px]"
                      {...settingsForm.register('access_log_keep_days', { valueAsNumber: true })}
                    />
                    {settingsForm.formState.errors.access_log_keep_days ? (
                      <p className="text-[12px] text-destructive">
                        {settingsForm.formState.errors.access_log_keep_days.message}
                      </p>
                    ) : (
                      <p className="text-[11px] text-muted-foreground">
                        下发至各节点 Agent 本地 JSONL 访问日志的保留天数（默认 7 天）
                        {' · '}
                        <span className="tabular-mono font-medium text-foreground" data-testid="settings-access-log-total">
                          全部节点当前占用：{fmtBytes(settingsQ.data?.access_log_total_bytes ?? 0)}
                          {(settingsQ.data?.access_log_nodes_reporting ?? 0) > 0
                            ? `（${settingsQ.data?.access_log_nodes_reporting} 台在线节点）`
                            : ''}
                        </span>
                      </p>
                    )}
                  </div>

                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="s-online-ip-window">在线 IP 统计窗口（60–3600 秒）</Label>
                    <Input
                      id="s-online-ip-window"
                      type="number"
                      min={60}
                      max={3600}
                      className="tabular-mono max-w-[180px]"
                      {...settingsForm.register('online_ip_window_sec', { valueAsNumber: true })}
                    />
                    {settingsForm.formState.errors.online_ip_window_sec ? (
                      <p className="text-[12px] text-destructive">
                        {settingsForm.formState.errors.online_ip_window_sec.message}
                      </p>
                    ) : (
                      <p className="text-[11px] text-muted-foreground">
                        统计用户跨节点活跃来源 IP 的滑动窗口时长（默认 300 秒）
                      </p>
                    )}
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="s-history-max-per-obj">单对象变更历史上限（10–1000 条）</Label>
                    <Input
                      id="s-history-max-per-obj"
                      type="number"
                      min={10}
                      max={1000}
                      className="tabular-mono max-w-[180px]"
                      {...settingsForm.register('config_history_max_per_object', { valueAsNumber: true })}
                    />
                    <p className="text-[11px] text-muted-foreground">
                      每个配置对象最多保留的历史快照条数（默认 100 条）
                    </p>
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="s-history-max-days">变更历史保留天数（7–3650 天）</Label>
                    <Input
                      id="s-history-max-days"
                      type="number"
                      min={7}
                      max={3650}
                      className="tabular-mono max-w-[180px]"
                      {...settingsForm.register('config_history_max_days', { valueAsNumber: true })}
                    />
                    <p className="text-[11px] text-muted-foreground">
                      超过该天数的配置变更历史将被定期清理（默认 180 天）
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="s-sub-leak-window">订阅泄露统计窗口（小时）</Label>
                    <Input
                      id="s-sub-leak-window"
                      type="number"
                      min={1}
                      max={720}
                      className="tabular-mono max-w-[160px]"
                      {...settingsForm.register('sub_leak_window_hours', { valueAsNumber: true })}
                    />
                    <p className="text-[11px] text-muted-foreground">
                      检测订阅拉取异常的时间窗口（默认 24 小时）
                    </p>
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="s-sub-leak-ips">不同来源 IP 阈值</Label>
                    <Input
                      id="s-sub-leak-ips"
                      type="number"
                      min={1}
                      max={1000}
                      className="tabular-mono max-w-[160px]"
                      {...settingsForm.register('sub_leak_ip_threshold', { valueAsNumber: true })}
                    />
                    <p className="text-[11px] text-muted-foreground">
                      窗口内非节点来源 IP 数达到该值即告警（默认 5）
                    </p>
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="s-sub-leak-countries">不同国家/地区阈值</Label>
                    <Input
                      id="s-sub-leak-countries"
                      type="number"
                      min={1}
                      max={100}
                      className="tabular-mono max-w-[160px]"
                      {...settingsForm.register('sub_leak_country_threshold', { valueAsNumber: true })}
                    />
                    <p className="text-[11px] text-muted-foreground">
                      窗口内不同国家数达到该值即告警（默认 3）
                    </p>
                  </div>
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

      <ConfirmDialog
        open={pendingAdminPathSubmit !== null}
        onOpenChange={(v) => {
          if (!v) setPendingAdminPathSubmit(null)
        }}
        title="确认修改管理后台路径"
        description={
          pendingAdminPathSubmit
            ? (() => {
                const next = normalizeAdminPath(pendingAdminPathSubmit.admin_path)
                const prefix = joinPaths(getBasePath(), next)
                const fullURL =
                  prefix === '/'
                    ? `${window.location.origin}/`
                    : `${window.location.origin}${prefix}/`
                return `修改后，管理后台的新完整访问地址为：${fullURL}。旧路径将立即返回 404，当前登录态会失效并跳转到新地址重新登录。请先记下新地址（忘记时可在宿主机运行 zproxy-master reset-admin-path 恢复）。`
              })()
            : ''
        }
        confirmLabel="确认修改并跳转"
        destructive
        loading={updateSettingsMut.isPending}
        onConfirm={() => {
          if (pendingAdminPathSubmit) {
            void doSaveSettings(pendingAdminPathSubmit)
          }
        }}
      />
    </div>
  )
}
