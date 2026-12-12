import { z } from 'zod'

// ==================== Settings（internal/master/server/settings.go） ====================

export const detectedProxySchema = z.object({
  cidr: z.string(),
  source: z.string(),
})
export type DetectedProxy = z.infer<typeof detectedProxySchema>

export const statusPageNodeSchema = z.object({
  node_id: z.number().int(),
  alias: z.string(),
  region_label: z.string().optional().default(''),
})
export type StatusPageNode = z.infer<typeof statusPageNodeSchema>

export const statusPageFieldsSchema = z.object({
  online: z.boolean().optional().default(true),
  cpu: z.boolean().optional().default(true),
  mem: z.boolean().optional().default(true),
  disk: z.boolean().optional().default(true),
  uptime: z.boolean().optional().default(true),
  load: z.boolean().optional().default(true),
  net_speed: z.boolean().optional().default(false),
  traffic: z.boolean().optional().default(false),
  region: z.boolean().optional().default(false),
})
export type StatusPageFields = z.infer<typeof statusPageFieldsSchema>

export const DEFAULT_STATUS_PAGE_FIELDS: StatusPageFields = {
  online: true,
  cpu: true,
  mem: true,
  disk: true,
  uptime: true,
  load: true,
  net_speed: false,
  traffic: false,
  region: false,
}

export const settingsSchema = z.object({
  panel_url: z.string(),
  sub_url: z.string(),
  admin_path: z.string().optional().default('/'),
  trusted_proxies: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
  trusted_proxies_auto: z.boolean().optional().default(true),
  trusted_proxies_cloudflare: z.boolean().optional().default(false),
  trusted_proxies_detected: z
    .array(detectedProxySchema)
    .nullish()
    .transform((v) => v ?? []),
  timezone: z.string(),
  sub_show_plan_info: z.boolean().optional().default(false),
  sub_name_template_direct: z.string().optional().default(''),
  sub_name_template_relay: z.string().optional().default(''),
  access_log_keep_days: z.number().int().optional().default(7),
  access_log_total_bytes: z.number().int().optional().default(0),
  access_log_nodes_reporting: z.number().int().optional().default(0),
  config_history_max_per_object: z.number().int().optional().default(100),
  config_history_max_days: z.number().int().optional().default(180),
  sub_leak_window_hours: z.number().int().optional().default(24),
  sub_leak_ip_threshold: z.number().int().optional().default(5),
  sub_leak_country_threshold: z.number().int().optional().default(3),
  online_ip_window_sec: z.number().int().optional().default(300),
  access_control_mode: z
    .enum(['strict', 'remote_dns_compat'])
    .optional()
    .default('strict'),
  access_control_degraded_nodes: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
  access_control_unknown_nodes: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
  access_control_degraded_unknown: z.boolean().optional().default(false),
  ipgeo_auto_update: z.boolean().optional(),
  agent_release_proxy: z.string().optional(),
  master_update_check_enabled: z.boolean().optional().default(true),
  portal_path: z.string().optional().default(''),
  status_page_enabled: z.boolean().optional().default(false),
  status_page_title: z.string().optional().default('服务器状态'),
  status_page_subtitle: z.string().optional().default(''),
  status_page_nodes: z
    .array(statusPageNodeSchema)
    .nullish()
    .transform((v) => v ?? []),
  status_page_fields: statusPageFieldsSchema.optional().default(DEFAULT_STATUS_PAGE_FIELDS),
  restart_required: z.boolean().optional(),
})
export type SettingsDTO = z.infer<typeof settingsSchema>

export interface UpdateSettingsRequest {
  panel_url?: string
  sub_url?: string
  admin_path?: string
  trusted_proxies?: string[]
  trusted_proxies_auto?: boolean
  trusted_proxies_cloudflare?: boolean
  timezone?: string
  sub_show_plan_info?: boolean
  sub_name_template_direct?: string
  sub_name_template_relay?: string
  access_log_keep_days?: number
  config_history_max_per_object?: number
  config_history_max_days?: number
  sub_leak_window_hours?: number
  sub_leak_ip_threshold?: number
  sub_leak_country_threshold?: number
  online_ip_window_sec?: number
  access_control_mode?: 'strict' | 'remote_dns_compat'
  ipgeo_auto_update?: boolean
  agent_release_proxy?: string
  master_update_check_enabled?: boolean
  portal_path?: string
  status_page_enabled?: boolean
  status_page_title?: string
  status_page_subtitle?: string
  status_page_nodes?: StatusPageNode[]
  status_page_fields?: StatusPageFields
}
