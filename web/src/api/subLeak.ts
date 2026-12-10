import { useQuery } from '@tanstack/react-query'
import { z } from 'zod'
import { requestJSON } from '@/api/http'

export type SubIPsWindow = '24h' | '7d' | '30d'

export const subFetchIPSchema = z.object({
  user_id: z.number().int(),
  ip: z.string(),
  country_code: z.string().optional().default(''),
  first_seen: z.number().int(),
  last_seen: z.number().int(),
  count: z.number().int(),
  last_ua: z.string().optional().default(''),
  via_node: z.boolean().optional().default(false),
})
export type SubFetchIP = z.infer<typeof subFetchIPSchema>

export const subLeakRiskSchema = z.object({
  risk: z.enum(['none', 'warn']).default('none'),
  distinct_ips: z.number().int().default(0),
  distinct_countries: z.number().int().default(0),
  countries: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
  via_node_count: z.number().int().default(0),
  window_hours: z.number().int().default(24),
  ip_threshold: z.number().int().default(5),
  country_threshold: z.number().int().default(3),
})
export type SubLeakRisk = z.infer<typeof subLeakRiskSchema>

const userSubIPsResponseSchema = z.object({
  window: z.string().default('24h'),
  items: z
    .array(subFetchIPSchema)
    .nullish()
    .transform((v) => v ?? []),
  risk: subLeakRiskSchema,
})
export type UserSubIPsResponse = z.infer<typeof userSubIPsResponseSchema>

export const subLeakKeys = {
  userSubIPs: (userId: number, window: SubIPsWindow) =>
    ['users', 'sub-ips', userId, window] as const,
}

export function getUserSubIPs(
  userId: number,
  window: SubIPsWindow = '24h',
): Promise<UserSubIPsResponse> {
  return requestJSON(
    `api/users/${userId}/sub-ips?window=${encodeURIComponent(window)}`,
    userSubIPsResponseSchema,
  )
}

export function useUserSubIPs(userId: number, window: SubIPsWindow = '24h', enabled = true) {
  return useQuery({
    queryKey: subLeakKeys.userSubIPs(userId, window),
    queryFn: () => getUserSubIPs(userId, window),
    enabled: enabled && userId > 0,
  })
}

export function countryCodeToFlag(code: string): string {
  const cc = (code || '').trim().toUpperCase()
  if (!/^[A-Z]{2}$/.test(cc)) return ''
  return String.fromCodePoint(cc.charCodeAt(0) + 127397, cc.charCodeAt(1) + 127397)
}
