import { z } from 'zod'

// ==================== Subscription Security（internal/master/server/sub_security.go） ====================

export const subSecuritySettingsSchema = z.object({
  disable_long_link: z.boolean().default(false),
  brute_force_enabled: z.boolean().default(true),
  brute_force_max_attempts: z.number().int().default(10),
  brute_force_window_sec: z.number().int().default(600),
  brute_force_ban_min: z.number().int().default(60),
  rate_limit_enabled: z.boolean().default(true),
  rate_limit_max: z.number().int().default(60),
  rate_limit_window_sec: z.number().int().default(600),
  skip_private_ip: z.boolean().default(true),
  only_proxy_clients: z.boolean().default(false),
})
export type SubSecuritySettings = z.infer<typeof subSecuritySettingsSchema>

export const subIPBanSchema = z.object({
  id: z.number().int(),
  ip: z.string(),
  reason: z.string().default(''),
  source: z.string().default('manual'),
  attempts: z.number().int().default(0),
  banned_at: z.number().int().default(0),
  expires_at: z.number().int().default(0),
  created_by: z.string().default(''),
})
export type SubIPBan = z.infer<typeof subIPBanSchema>

export const subIPBansListResponseSchema = z.object({
  items: z
    .array(subIPBanSchema)
    .nullish()
    .transform((v) => v ?? []),
})

export const subShortCodeResponseSchema = z.object({
  short_code: z.string(),
  short_url: z.string(),
})
export type SubShortCodeResponse = z.infer<typeof subShortCodeResponseSchema>
