import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { requestJSON } from '@/api/http'
import { okResponseSchema, type OkResponse } from '@/api/types'
import {
  subIPBanSchema,
  subIPBansListResponseSchema,
  subSecuritySettingsSchema,
  subShortCodeResponseSchema,
  type SubIPBan,
  type SubSecuritySettings,
  type SubShortCodeResponse,
} from '@/api/types/subSecurity'

export * from '@/api/types/subSecurity'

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
