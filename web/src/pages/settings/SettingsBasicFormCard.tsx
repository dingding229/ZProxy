import { useEffect, useMemo, useRef, useState } from 'react'
import { useForm } from 'react-hook-form'
import { AlertTriangle } from 'lucide-react'
import { toast } from 'sonner'
import { getBasePath, joinPaths } from '@/api/http'
import { useSettings, useUpdateSettings } from '@/api/settings'
import type { SessionItem } from '@/api/sessions'
import { zodResolver } from '@/lib/form'
import { fmtBytes } from '@/lib/format'
import { bypassUnsavedGuard, useUnsavedGuard } from '@/lib/useDirtyForm'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import {
  COMMON_TIMEZONES,
  normalizeAdminPath,
  parseTrustedProxies,
  settingsAccessSchema,
  settingsRetentionSchema,
  settingsSubscriptionSchema,
  type SettingsFormValues,
} from './settingsFormSchema'
import { SettingsTrustedProxiesField } from './SettingsTrustedProxiesField'

export type SettingsBasicSection = 'access' | 'subscription' | 'retention'

const SECTION_META: Record<SettingsBasicSection, { title: string; desc: string }> = {
  access: {
    title: '访问地址与基础参数',
    desc: '配置面板公开地址、订阅域名、后台路径、可信反代 CIDR 与统计时区',
  },
  subscription: {
    title: '订阅展示与泄露检测',
    desc: '配置订阅节点命名模板、流量到期提示节点与订阅泄露告警阈值',
  },
  retention: {
    title: '日志保留与统计窗口',
    desc: '配置节点访问日志保留天数、在线 IP 统计窗口与配置变更历史保留策略',
  },
}

export function SettingsBasicFormCard({
  section = 'access',
  currentSession,
}: {
  section?: SettingsBasicSection
  currentSession?: SessionItem
}) {
  const [restartNotice, setRestartNotice] = useState(false)
  const [pendingAdminPathSubmit, setPendingAdminPathSubmit] = useState<SettingsFormValues | null>(
    null,
  )

  const settingsQ = useSettings()
  const updateSettingsMut = useUpdateSettings()

  const sectionSchema =
    section === 'access'
      ? settingsAccessSchema
      : section === 'subscription'
        ? settingsSubscriptionSchema
        : settingsRetentionSchema

  const settingsForm = useForm<SettingsFormValues>({
    resolver: zodResolver(sectionSchema as never) as never,
    defaultValues: {
      panel_url: '',
      sub_url: '',
      admin_path: '/',
      trusted_proxies_text: '',
      trusted_proxies_auto: true,
      trusted_proxies_cloudflare: false,
      cloudflare_ips_interval: 'daily',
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
      access_control_remote_dns_compat: false,
      snell_sniff_enabled: true,
    },
  })

  const buildDefaultsFromServer = () => {
    const d = settingsQ.data
    if (!d) return null
    return {
      panel_url: d.panel_url,
      sub_url: d.sub_url,
      admin_path: d.admin_path || '/',
      trusted_proxies_text: d.trusted_proxies.join(', '),
      trusted_proxies_auto: d.trusted_proxies_auto ?? true,
      trusted_proxies_cloudflare: d.trusted_proxies_cloudflare ?? false,
      cloudflare_ips_interval: d.cloudflare_ips?.interval ?? 'daily',
      timezone: d.timezone || 'Asia/Shanghai',
      sub_show_plan_info: Boolean(d.sub_show_plan_info),
      sub_name_template_direct: d.sub_name_template_direct ?? '',
      sub_name_template_relay: d.sub_name_template_relay ?? '',
      access_log_keep_days: d.access_log_keep_days ?? 7,
      config_history_max_per_object: d.config_history_max_per_object ?? 100,
      config_history_max_days: d.config_history_max_days ?? 180,
      sub_leak_window_hours: d.sub_leak_window_hours ?? 24,
      sub_leak_ip_threshold: d.sub_leak_ip_threshold ?? 5,
      sub_leak_country_threshold: d.sub_leak_country_threshold ?? 3,
      online_ip_window_sec: d.online_ip_window_sec ?? 300,
      access_control_remote_dns_compat: d.access_control_mode === 'remote_dns_compat',
      snell_sniff_enabled: d.snell_sniff_enabled ?? true,
    }
  }

  const initializedRef = useRef(false)
  const isDirty = settingsForm.formState.isDirty
  useUnsavedGuard(isDirty)

  useEffect(() => {
    const defaults = buildDefaultsFromServer()
    if (!defaults) return
    // 仅在首次加载或表单无未保存修改时同步服务端值，避免同页其他卡片保存或窗口重聚焦冲掉未保存草稿
    if (!initializedRef.current || !settingsForm.formState.isDirty) {
      initializedRef.current = true
      settingsForm.reset(defaults)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [settingsQ.data])

  const timezoneVal = settingsForm.watch('timezone')
  const subShowPlanInfoVal = settingsForm.watch('sub_show_plan_info')
  const remoteDNSCompatVal = settingsForm.watch('access_control_remote_dns_compat')
  const snellSniffVal = settingsForm.watch('snell_sniff_enabled')
  const timezoneOptions = useMemo(() => {
    const list = new Set(COMMON_TIMEZONES)
    if (timezoneVal) list.add(timezoneVal)
    return Array.from(list).map((tz) => ({ value: tz, label: tz }))
  }, [timezoneVal])

  const doSaveSettings = async (values: SettingsFormValues) => {
    const srv = settingsQ.data
    const prevAdminPath = normalizeAdminPath(srv?.admin_path || '/')
    const nextAdminPath =
      section === 'access' ? normalizeAdminPath(values.admin_path) : prevAdminPath
    const adminPathChanged = section === 'access' && nextAdminPath !== prevAdminPath

    const payload =
      section === 'access'
        ? {
            panel_url: values.panel_url,
            sub_url: values.sub_url,
            admin_path: nextAdminPath,
            trusted_proxies: parseTrustedProxies(values.trusted_proxies_text),
            trusted_proxies_auto: values.trusted_proxies_auto,
            trusted_proxies_cloudflare: values.trusted_proxies_cloudflare,
            cloudflare_ips_interval: values.cloudflare_ips_interval,
            timezone: values.timezone,
          }
        : section === 'subscription'
          ? {
              sub_show_plan_info: values.sub_show_plan_info,
              sub_name_template_direct: values.sub_name_template_direct.trim(),
              sub_name_template_relay: values.sub_name_template_relay.trim(),
              sub_leak_window_hours: values.sub_leak_window_hours,
              sub_leak_ip_threshold: values.sub_leak_ip_threshold,
              sub_leak_country_threshold: values.sub_leak_country_threshold,
            }
          : {
              access_log_keep_days: values.access_log_keep_days,
              config_history_max_per_object: values.config_history_max_per_object,
              config_history_max_days: values.config_history_max_days,
              online_ip_window_sec: values.online_ip_window_sec,
              access_control_mode: values.access_control_remote_dns_compat
                ? ('remote_dns_compat' as const)
                : ('strict' as const),
              snell_sniff_enabled: values.snell_sniff_enabled,
            }

    try {
      const res = await updateSettingsMut.mutateAsync(payload)
      setPendingAdminPathSubmit(null)
      settingsForm.reset({
        ...values,
        admin_path: nextAdminPath,
      })
      if (adminPathChanged) {
        bypassUnsavedGuard()
        const nextPrefix = joinPaths(getBasePath(), nextAdminPath)
        const target =
          nextPrefix === '/'
            ? `${window.location.origin}/login`
            : `${window.location.origin}${nextPrefix}/login`
        toast.success('后台路径已更新，正在跳转到新地址…')
        window.location.assign(target)
        return
      }
      if (res.restart_required) {
        setRestartNotice(true)
        toast.warning('设置已保存，部分变更需要重启主控后生效')
      } else {
        setRestartNotice(false)
        toast.success('设置已保存并立即生效')
      }
    } catch (err) {
      setPendingAdminPathSubmit(null)
      toast.error(err instanceof Error ? err.message : '保存设置失败')
    }
  }

  const onSaveSettings = async (values: SettingsFormValues) => {
    if (section === 'access') {
      const prevAdminPath = normalizeAdminPath(settingsQ.data?.admin_path || '/')
      const nextAdminPath = normalizeAdminPath(values.admin_path)
      if (nextAdminPath !== prevAdminPath) {
        setPendingAdminPathSubmit(values)
        return
      }
    }
    await doSaveSettings(values)
  }

  const handleRevert = () => {
    const defaults = buildDefaultsFromServer()
    if (defaults) settingsForm.reset(defaults)
  }

  const meta = SECTION_META[section]

  return (
    <>
      <Card>
        <CardHeader className="flex-wrap gap-3">
          <div>
            <CardTitle className="flex flex-wrap items-center gap-2">
              <span>{meta.title}</span>
              {isDirty && <Badge variant="warning">有未保存修改</Badge>}
            </CardTitle>
            <CardDescription>{meta.desc}</CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          {settingsQ.isLoading ? (
            <div className="flex flex-col gap-3.5">
              {[0, 1, 2].map((i) => (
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
                  <div className="flex items-start justify-between gap-4 rounded-lg border border-border/70 bg-muted/20 px-3.5 py-3">
                    <div className="flex flex-col gap-1">
                      <Label htmlFor="s-snell-sniff-enabled" className="text-[13px] font-medium">
                        Snell 流量协议识别
                      </Label>
                      <p className="text-[12px] text-muted-foreground">
                        开启后，对命中协议类访问规则（如 BitTorrent）的 Snell 审计用户透明重定向至 Agent 识别首包，会增加一层本机用户态转发（需 Agent 1.0.2+）
                      </p>
                    </div>
                    <Switch
                      id="s-snell-sniff-enabled"
                      checked={Boolean(snellSniffVal)}
                      onChange={(next) =>
                        settingsForm.setValue('snell_sniff_enabled', next, {
                          shouldDirty: true,
                        })
                      }
                    />
                  </div>
                </div>
              )}

              {section === 'access' && (
                <>
                  <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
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
                  </div>

                  <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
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

                    <div className="flex flex-col gap-1.5">
                      <Label>时区</Label>
                      <Select
                        value={timezoneVal}
                        onChange={(v) =>
                          settingsForm.setValue('timezone', v, {
                            shouldValidate: true,
                            shouldDirty: true,
                          })
                        }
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
                  </div>

                  <SettingsTrustedProxiesField
                    settingsForm={settingsForm}
                    settingsData={settingsQ.data}
                    currentSession={currentSession}
                  />
                </>
              )}

              {section === 'subscription' && (
                <>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="s-sub-tpl-direct">订阅直连节点名称模板</Label>
                      <Input
                        id="s-sub-tpl-direct"
                        className="tabular-mono"
                        placeholder="{flag} {landing} | {protocol}"
                        {...settingsForm.register('sub_name_template_direct')}
                      />
                    </div>
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="s-sub-tpl-relay">订阅转发节点名称模板</Label>
                      <Input
                        id="s-sub-tpl-relay"
                        className="tabular-mono"
                        placeholder="{flag} {entry} -> {landing} | {protocol}"
                        {...settingsForm.register('sub_name_template_relay')}
                      />
                    </div>
                    <p className="text-[11px] text-muted-foreground sm:col-span-2">
                      可用占位符：
                      <code className="tabular-mono">{'{flag}'}</code>（落地国旗）、
                      <code className="tabular-mono">{'{entry}'}</code>（入口节点）、
                      <code className="tabular-mono">{'{landing}'}</code>（落地节点）、
                      <code className="tabular-mono">{'{protocol}'}</code>（协议）、
                      <code className="tabular-mono">{'{name}'}</code>（入站名称）、
                      <code className="tabular-mono">{'{node}'}</code>（落地节点，同 {'{landing}'}）、
                      <code className="tabular-mono">{'{relay}'}</code>（完整转发链路）、
                      <code className="tabular-mono">{'{inbound}'}</code>（入站标识）、
                      <code className="tabular-mono">{'{port}'}</code>（端口）。留空使用默认模板。
                    </p>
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
                    <Switch
                      checked={subShowPlanInfoVal}
                      onChange={(next) =>
                        settingsForm.setValue('sub_show_plan_info', next, {
                          shouldDirty: true,
                        })
                      }
                      ariaLabel="订阅追加剩余流量与到期信息节点"
                    />
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="s-sub-leak-window">订阅泄露统计窗口（小时）</Label>
                      <Input
                        id="s-sub-leak-window"
                        type="number"
                        min={1}
                        max={720}
                        className="tabular-mono"
                        {...settingsForm.register('sub_leak_window_hours', { valueAsNumber: true })}
                      />
                      {settingsForm.formState.errors.sub_leak_window_hours ? (
                        <p className="text-[12px] text-destructive">
                          {settingsForm.formState.errors.sub_leak_window_hours.message}
                        </p>
                      ) : (
                        <p className="text-[11px] text-muted-foreground">
                          检测订阅拉取异常的时间窗口（默认 24 小时）
                        </p>
                      )}
                    </div>
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="s-sub-leak-ips">不同来源 IP 阈值</Label>
                      <Input
                        id="s-sub-leak-ips"
                        type="number"
                        min={1}
                        max={1000}
                        className="tabular-mono"
                        {...settingsForm.register('sub_leak_ip_threshold', { valueAsNumber: true })}
                      />
                      {settingsForm.formState.errors.sub_leak_ip_threshold ? (
                        <p className="text-[12px] text-destructive">
                          {settingsForm.formState.errors.sub_leak_ip_threshold.message}
                        </p>
                      ) : (
                        <p className="text-[11px] text-muted-foreground">
                          窗口内非节点来源 IP 数达到该值即告警（默认 5）
                        </p>
                      )}
                    </div>
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="s-sub-leak-countries">不同国家/地区阈值</Label>
                      <Input
                        id="s-sub-leak-countries"
                        type="number"
                        min={1}
                        max={100}
                        className="tabular-mono"
                        {...settingsForm.register('sub_leak_country_threshold', {
                          valueAsNumber: true,
                        })}
                      />
                      {settingsForm.formState.errors.sub_leak_country_threshold ? (
                        <p className="text-[12px] text-destructive">
                          {settingsForm.formState.errors.sub_leak_country_threshold.message}
                        </p>
                      ) : (
                        <p className="text-[11px] text-muted-foreground">
                          窗口内不同国家数达到该值即告警（默认 3）
                        </p>
                      )}
                    </div>
                  </div>
                </>
              )}

              {section === 'retention' && (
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
                        <span
                          className="tabular-mono font-medium text-foreground"
                          data-testid="settings-access-log-total"
                        >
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

                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="s-history-max-per-obj">单对象变更历史上限（10–1000 条）</Label>
                    <Input
                      id="s-history-max-per-obj"
                      type="number"
                      min={10}
                      max={1000}
                      className="tabular-mono max-w-[180px]"
                      {...settingsForm.register('config_history_max_per_object', {
                        valueAsNumber: true,
                      })}
                    />
                    {settingsForm.formState.errors.config_history_max_per_object ? (
                      <p className="text-[12px] text-destructive">
                        {settingsForm.formState.errors.config_history_max_per_object.message}
                      </p>
                    ) : (
                      <p className="text-[11px] text-muted-foreground">
                        每个配置对象最多保留的历史快照条数（默认 100 条）
                      </p>
                    )}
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
                    {settingsForm.formState.errors.config_history_max_days ? (
                      <p className="text-[12px] text-destructive">
                        {settingsForm.formState.errors.config_history_max_days.message}
                      </p>
                    ) : (
                      <p className="text-[11px] text-muted-foreground">
                        超过该天数的配置变更历史将被定期清理（默认 180 天）
                      </p>
                    )}
                  </div>

                  <div className="flex items-start justify-between gap-4 rounded-lg border border-border/70 bg-muted/20 px-3.5 py-3">
                    <div className="flex flex-col gap-1">
                      <Label htmlFor="s-access-control-remote-dns" className="text-[13px] font-medium">
                        访问控制：远端 DNS 兼容
                      </Label>
                      <p className="text-[12px] text-muted-foreground">
                        远端 DNS 兼容：代理出站时无法本地解析的域名放行，IP 段规则可能失效
                      </p>
                    </div>
                    <Switch
                      id="s-access-control-remote-dns"
                      checked={Boolean(remoteDNSCompatVal)}
                      onChange={(next) =>
                        settingsForm.setValue('access_control_remote_dns_compat', next, {
                          shouldDirty: true,
                        })
                      }
                    />
                  </div>
                  {!remoteDNSCompatVal &&
                    (settingsQ.data?.access_control_unknown_nodes?.length ?? 0) > 0 && (
                      <div
                        className="flex items-start gap-2.5 rounded-lg border border-border bg-muted/40 px-3.5 py-2.5 text-[12px] text-muted-foreground"
                        data-testid="settings-access-control-unconfirmed-alert"
                      >
                        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                        <div className="min-w-0 leading-relaxed">
                          存在 {settingsQ.data!.access_control_unknown_nodes.length} 个节点的严格模式生效状态未知（离线或尚未确认最新配置）：
                          {settingsQ.data!.access_control_unknown_nodes.join('、')}。
                        </div>
                      </div>
                    )}
                  <div className="flex items-start justify-between gap-4 rounded-lg border border-border/70 bg-muted/20 px-3.5 py-3">
                    <div className="flex flex-col gap-1">
                      <Label htmlFor="s-snell-sniff-enabled" className="text-[13px] font-medium">
                        Snell 流量协议识别
                      </Label>
                      <p className="text-[12px] text-muted-foreground">
                        开启后，对命中协议类访问规则（如 BitTorrent）的 Snell 审计用户透明重定向至 Agent 识别首包，会增加一层本机用户态转发（需 Agent 1.0.2+）
                      </p>
                    </div>
                    <Switch
                      id="s-snell-sniff-enabled"
                      checked={Boolean(snellSniffVal)}
                      onChange={(next) =>
                        settingsForm.setValue('snell_sniff_enabled', next, {
                          shouldDirty: true,
                        })
                      }
                    />
                  </div>
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-1">
                {isDirty && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={updateSettingsMut.isPending}
                    onClick={handleRevert}
                  >
                    撤销
                  </Button>
                )}
                <Button
                  type="submit"
                  variant="default"
                  size="sm"
                  disabled={!isDirty || updateSettingsMut.isPending}
                >
                  {updateSettingsMut.isPending ? '保存中…' : '保存'}
                </Button>
              </div>
            </form>
          )}
        </CardContent>
      </Card>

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
    </>
  )
}
