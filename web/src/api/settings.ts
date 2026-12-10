import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { requestJSON } from '@/api/http'
import { setDisplayTimeZone } from '@/lib/format'
import {
  settingsSchema,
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
