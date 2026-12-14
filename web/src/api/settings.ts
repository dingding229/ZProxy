import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { requestJSON } from '@/api/http'
import { setDisplayTimeZone } from '@/lib/format'
import {
  cloudflareIPsStatusSchema,
  settingsSchema,
  type CloudflareIPsStatus,
  type SettingsDTO,
  type UpdateSettingsRequest,
} from '@/api/types/settings'

export * from '@/api/types/settings'

export const settingsKeys = {
  all: ['settings'] as const,
}

export async function getSettings(): Promise<SettingsDTO> {
  const data = await requestJSON('api/settings', settingsSchema)
  setDisplayTimeZone(data.timezone)
  return data
}

export async function updateSettings(req: UpdateSettingsRequest): Promise<SettingsDTO> {
  const data = await requestJSON('api/settings', settingsSchema, {
    method: 'PUT',
    body: req,
  })
  setDisplayTimeZone(data.timezone)
  return data
}

export function useSettings() {
  return useQuery({
    queryKey: settingsKeys.all,
    queryFn: getSettings,
  })
}

export function useUpdateSettings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: UpdateSettingsRequest) => updateSettings(req),
    onSuccess: (updated) => {
      qc.setQueryData(settingsKeys.all, updated)
      void qc.invalidateQueries({ queryKey: ['users', 'subscription'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export async function updateCloudflareIPs(): Promise<CloudflareIPsStatus> {
  return requestJSON('api/settings/cloudflare-ips/update', cloudflareIPsStatusSchema, {
    method: 'POST',
    body: {},
  })
}

export function useUpdateCloudflareIPs() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => updateCloudflareIPs(),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: settingsKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}
