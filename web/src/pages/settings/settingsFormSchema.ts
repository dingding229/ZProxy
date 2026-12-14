import { z } from 'zod'

export const COMMON_TIMEZONES = [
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

export function normalizeAdminPath(raw: string): string {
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

export const settingsFormSchema = z.object({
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
  trusted_proxies_cloudflare: z.boolean(),
  cloudflare_ips_interval: z.enum(['daily', 'weekly', 'off']),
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
  access_control_remote_dns_compat: z.boolean(),
  snell_sniff_enabled: z.boolean(),
})

export type SettingsFormValues = z.infer<typeof settingsFormSchema>

export const settingsAccessSchema = settingsFormSchema.pick({
  panel_url: true,
  sub_url: true,
  admin_path: true,
  trusted_proxies_text: true,
  trusted_proxies_auto: true,
  trusted_proxies_cloudflare: true,
  cloudflare_ips_interval: true,
  timezone: true,
})

export const settingsSubscriptionSchema = settingsFormSchema.pick({
  sub_show_plan_info: true,
  sub_name_template_direct: true,
  sub_name_template_relay: true,
  sub_leak_window_hours: true,
  sub_leak_ip_threshold: true,
  sub_leak_country_threshold: true,
})

export const settingsRetentionSchema = settingsFormSchema.pick({
  access_log_keep_days: true,
  config_history_max_per_object: true,
  config_history_max_days: true,
  online_ip_window_sec: true,
  access_control_remote_dns_compat: true,
  snell_sniff_enabled: true,
})

export const passwordSchema = z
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

export type PasswordFormValues = z.infer<typeof passwordSchema>

export function parseTrustedProxies(raw: string): string[] {
  return raw
    .split(/[,\n]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}
