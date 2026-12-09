import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { requestJSON } from '@/api/http'

export const configHistoryTypeSchema = z.object({
  type: z.string(),
  label: z.string(),
  can_rollback: z.boolean().optional().default(true),
})
export type ConfigHistoryType = z.infer<typeof configHistoryTypeSchema>

export const configHistoryItemSchema = z.object({
  id: z.number().int(),
  object_type: z.string(),
  object_label: z.string().optional().default(''),
  object_id: z.string(),
  object_name: z.string().optional().default(''),
  action: z.string(),
  before: z.unknown().optional(),
  after: z.unknown().optional(),
  actor: z.string().optional().default(''),
  ip: z.string().optional().default(''),
  rollback_of: z.number().int().nullish(),
  created_at: z.number().int(),
})
export type ConfigHistoryItem = z.infer<typeof configHistoryItemSchema>

export const jsonDiffEntrySchema = z.object({
  path: z.string(),
  kind: z.enum(['added', 'removed', 'changed']),
  before: z.unknown().optional(),
  after: z.unknown().optional(),
})
export type JSONDiffEntry = z.infer<typeof jsonDiffEntrySchema>

const typesRespSchema = z.object({
  types: z.array(configHistoryTypeSchema).nullish().transform((v) => v ?? []),
})

const listRespSchema = z.object({
  items: z.array(configHistoryItemSchema).nullish().transform((v) => v ?? []),
  has_more: z.boolean().optional().default(false),
})

const detailRespSchema = z.object({
  item: configHistoryItemSchema,
  diff: z.array(jsonDiffEntrySchema).nullish().transform((v) => v ?? []),
})
export type ConfigHistoryDetail = z.infer<typeof detailRespSchema>

const rollbackRespSchema = z.object({
  ok: z.boolean(),
  history_id: z.number().int(),
  target: z.string(),
  object_type: z.string(),
  object_id: z.string(),
  recreated: z.boolean().optional().default(false),
  message: z.string().optional().default(''),
})
export type ConfigHistoryRollbackResult = z.infer<typeof rollbackRespSchema>

export interface ConfigHistoryFilter {
  object_type?: string
  object_id?: string
  action?: string
  actor?: string
  from?: number
  to?: number
  before_id?: number
  limit?: number
}

export const configHistoryKeys = {
  all: ['config-history'] as const,
  types: ['config-history', 'types'] as const,
  list: (filter: ConfigHistoryFilter) => ['config-history', 'list', filter] as const,
  detail: (id: number) => ['config-history', 'detail', id] as const,
}

export function getConfigHistoryTypes(): Promise<ConfigHistoryType[]> {
  return requestJSON('api/config-history/types', typesRespSchema).then((r) => r.types)
}

export function listConfigHistory(filter: ConfigHistoryFilter = {}) {
  const qs = new URLSearchParams()
  if (filter.object_type) qs.set('object_type', filter.object_type)
  if (filter.object_id) qs.set('object_id', filter.object_id)
  if (filter.action) qs.set('action', filter.action)
  if (filter.actor) qs.set('actor', filter.actor)
  if (filter.from) qs.set('from', String(filter.from))
  if (filter.to) qs.set('to', String(filter.to))
  if (filter.before_id) qs.set('before_id', String(filter.before_id))
  if (filter.limit) qs.set('limit', String(filter.limit))
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return requestJSON(`api/config-history${suffix}`, listRespSchema)
}

export function getConfigHistoryDetail(id: number): Promise<ConfigHistoryDetail> {
  return requestJSON(`api/config-history/${id}`, detailRespSchema)
}

export function rollbackConfigHistory(
  id: number,
  target: 'before' | 'after' = 'before',
): Promise<ConfigHistoryRollbackResult> {
  return requestJSON(`api/config-history/${id}/rollback`, rollbackRespSchema, {
    method: 'POST',
    body: { target },
  })
}

export function useConfigHistoryTypes() {
  return useQuery({
    queryKey: configHistoryKeys.types,
    queryFn: getConfigHistoryTypes,
    staleTime: 60_000,
  })
}

export function useConfigHistoryList(filter: ConfigHistoryFilter = {}, enabled = true) {
  return useQuery({
    queryKey: configHistoryKeys.list(filter),
    queryFn: () => listConfigHistory(filter),
    enabled,
  })
}

export function useConfigHistoryDetail(id: number | null) {
  return useQuery({
    queryKey: configHistoryKeys.detail(id ?? 0),
    queryFn: () => getConfigHistoryDetail(id!),
    enabled: Boolean(id && id > 0),
  })
}

export function useRollbackConfigHistory() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, target }: { id: number; target: 'before' | 'after' }) =>
      rollbackConfigHistory(id, target),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: configHistoryKeys.all })
      void qc.invalidateQueries({ queryKey: ['inbounds'] })
      void qc.invalidateQueries({ queryKey: ['forwards'] })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['outbounds'] })
      void qc.invalidateQueries({ queryKey: ['route-sets'] })
      void qc.invalidateQueries({ queryKey: ['plans'] })
      void qc.invalidateQueries({ queryKey: ['settings'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}
