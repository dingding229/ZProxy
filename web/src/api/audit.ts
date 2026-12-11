import { useQuery } from '@tanstack/react-query'
import { z } from 'zod'
import { requestJSON } from './http'

const auditLogItemSchema = z.object({
  id: z.number(),
  actor: z.string().default(''),
  action: z.string().default(''),
  target: z.string().default(''),
  detail: z.record(z.string(), z.unknown()).nullish().transform((v) => v ?? {}),
  ip: z.string().default(''),
  created_at: z.number().default(0),
})

const auditLogsResponseSchema = z.object({
  logs: z.array(auditLogItemSchema).nullish().transform((v) => v ?? []),
})

export type AuditLogItem = z.infer<typeof auditLogItemSchema>

export const auditApi = {
  listAuditLogs(limit = 50, beforeId?: number, signal?: AbortSignal) {
    const params = new URLSearchParams({ limit: String(limit) })
    if (beforeId && beforeId > 0) {
      params.set('before_id', String(beforeId))
    }
    return requestJSON(`api/audit-logs?${params.toString()}`, auditLogsResponseSchema, { signal })
  },
}

export function useAuditLogs(
  limit = 50,
  beforeId?: number,
  options?: { enabled?: boolean },
) {
  return useQuery({
    queryKey: ['audit-logs', limit, beforeId ?? 0],
    queryFn: async ({ signal }) => (await auditApi.listAuditLogs(limit, beforeId, signal)).logs,
    enabled: options?.enabled ?? true,
  })
}
