import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { requestJSON } from '@/api/http'

export const settingsSchema = z.object({
  panel_url: z.string(),
  sub_url: z.string(),
  trusted_proxies: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
  timezone: z.string(),
  ipgeo_auto_update: z.boolean().optional(),
  agent_release_source: z.string().optional(),
  agent_release_proxy: z.string().optional(),
  restart_required: z.boolean().optional(),
})
export type SettingsDTO = z.infer<typeof settingsSchema>

export interface UpdateSettingsRequest {
  panel_url?: string
  sub_url?: string
  trusted_proxies?: string[]
  timezone?: string
  ipgeo_auto_update?: boolean
  agent_release_source?: string
  agent_release_proxy?: string
}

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
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}
