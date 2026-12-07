import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { requestJSON } from '@/api/http'
import { okResponseSchema, type OkResponse } from '@/api/types'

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

export const subSecurityKeys = {
  settings: ['settings', 'sub-security'] as const,
  bans: ['sub-security', 'bans'] as const,
}

export function getSubSecuritySettings(): Promise<SubSecuritySettings> {
  return requestJSON('api/settings/sub-security', subSecuritySettingsSchema)
}

export function updateSubSecuritySettings(
  req: Partial<SubSecuritySettings>,
): Promise<SubSecuritySettings> {
  return requestJSON('api/settings/sub-security', subSecuritySettingsSchema, {
    method: 'PUT',
    body: req,
  })
}

export function listSubIPBans(): Promise<SubIPBan[]> {
  return requestJSON('api/sub-security/bans', subIPBansListResponseSchema).then((r) => r.items)
}

export function addSubIPBan(req: {
  ip: string
  duration_min: number
  reason?: string
}): Promise<SubIPBan> {
  return requestJSON('api/sub-security/bans', subIPBanSchema, {
    method: 'POST',
    body: req,
  })
}

export function deleteSubIPBan(id: number): Promise<OkResponse> {
  return requestJSON(`api/sub-security/bans/${id}`, okResponseSchema, {
    method: 'DELETE',
    body: {},
  })
}

export function generateUserSubShortCode(userId: number): Promise<SubShortCodeResponse> {
  return requestJSON(`api/users/${userId}/sub-short-code`, subShortCodeResponseSchema, {
    method: 'POST',
    body: {},
  })
}

export function useSubSecuritySettings() {
  return useQuery({
    queryKey: subSecurityKeys.settings,
    queryFn: getSubSecuritySettings,
  })
}

export function useUpdateSubSecuritySettings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: Partial<SubSecuritySettings>) => updateSubSecuritySettings(req),
    onSuccess: (updated) => {
      qc.setQueryData(subSecurityKeys.settings, updated)
      void qc.invalidateQueries({ queryKey: ['users', 'subscription'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useSubIPBans() {
  return useQuery({
    queryKey: subSecurityKeys.bans,
    queryFn: listSubIPBans,
    refetchInterval: 30_000,
  })
}

export function useAddSubIPBan() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: addSubIPBan,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: subSecurityKeys.bans })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useDeleteSubIPBan() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) => deleteSubIPBan(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: subSecurityKeys.bans })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useGenerateUserSubShortCode(userId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => generateUserSubShortCode(userId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['users', 'subscription', userId] })
      void qc.invalidateQueries({ queryKey: ['users', 'detail', userId] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}
