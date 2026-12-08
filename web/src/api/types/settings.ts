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
  ipgeo_auto_update: z.boolean().optional(),
  agent_release_proxy: z.string().optional(),
  restart_required: z.boolean().optional(),
})
export type SettingsDTO = z.infer<typeof settingsSchema>

export interface UpdateSettingsRequest {
  panel_url?: string
  sub_url?: string
  trusted_proxies?: string[]
  trusted_proxies_auto?: boolean
  timezone?: string
  sub_show_plan_info?: boolean
  ipgeo_auto_update?: boolean
  agent_release_proxy?: string
}
