import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { requestJSON } from '@/api/http'
import {
  settingsSchema,
  type SettingsDTO,
  type UpdateSettingsRequest,
} from '@/api/types/settings'

export * from '@/api/types/settings'

export const settingsKeys = {
  all: ['settings'] as const,
}

export function getSettings(): Promise<SettingsDTO> {
  return requestJSON('api/settings', settingsSchema)
}

export function updateSettings(req: UpdateSettingsRequest): Promise<SettingsDTO> {
  return requestJSON('api/settings', settingsSchema, {
    method: 'PUT',
    body: req,
  })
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
