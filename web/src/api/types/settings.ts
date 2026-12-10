import { z } from 'zod'

// ==================== Settings（internal/master/server/settings.go） ====================

export const detectedProxySchema = z.object({
  cidr: z.string(),
  source: z.string(),
})
export type DetectedProxy = z.infer<typeof detectedProxySchema>

export const settingsSchema = z.object({
  panel_url: z.string(),
  sub_url: z.string(),
  admin_path: z.string().optional().default('/'),
  trusted_proxies: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
  trusted_proxies_auto: z.boolean().optional().default(true),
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
  ipgeo_auto_update: z.boolean().optional(),
  agent_release_proxy: z.string().optional(),
  master_update_check_enabled: z.boolean().optional().default(true),
  restart_required: z.boolean().optional(),
})
export type SettingsDTO = z.infer<typeof settingsSchema>

export interface UpdateSettingsRequest {
  panel_url?: string
  sub_url?: string
  admin_path?: string
  trusted_proxies?: string[]
  trusted_proxies_auto?: boolean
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
  ipgeo_auto_update?: boolean
  agent_release_proxy?: string
  master_update_check_enabled?: boolean
}
