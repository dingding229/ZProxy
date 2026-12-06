import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { requestJSON } from '@/api/http'
import { okResponseSchema, type OkResponse } from '@/api/types'

export const sessionSchema = z.object({
  id: z.string(),
  created_at: z.number().int(),
  expires_at: z.number().int(),
  ip: z.string(),
  user_agent: z.string(),
  current: z.boolean(),
})
export type SessionItem = z.infer<typeof sessionSchema>

export const sessionsResponseSchema = z.object({
  sessions: z
    .array(sessionSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type SessionsResponse = z.infer<typeof sessionsResponseSchema>

export const sessionKeys = {
  all: ['auth', 'sessions'] as const,
}

export function listSessions(): Promise<SessionsResponse> {
  return requestJSON('api/auth/sessions', sessionsResponseSchema)
}

export function revokeSession(id: string): Promise<OkResponse> {
  return requestJSON(`api/auth/sessions/${encodeURIComponent(id)}`, okResponseSchema, {
    method: 'DELETE',
    body: {},
  })
}

export function revokeOtherSessions(): Promise<OkResponse> {
  return requestJSON('api/auth/sessions/revoke-others', okResponseSchema, {
    method: 'POST',
    body: {},
  })
}

export function useSessions() {
  return useQuery({
    queryKey: sessionKeys.all,
    queryFn: listSessions,
  })
}

export function useRevokeSession() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => revokeSession(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: sessionKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useRevokeOtherSessions() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: revokeOtherSessions,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: sessionKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}
