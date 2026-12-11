import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { request, requestJSON } from './http'

export const ipBlockItemSchema = z.object({
  id: z.number(),
  prefix: z.string(),
  remark: z.string().default(''),
  source: z.string().default('manual'),
  reason: z.string().default(''),
  all_nodes: z.boolean().default(true),
  node_ids: z.array(z.number()).nullish().transform((v) => v ?? []),
  enabled: z.boolean().default(true),
  expires_at: z.number().default(0),
  hit_count: z.number().default(0),
  hit_packets: z.number().default(0),
  last_hit_at: z.number().default(0),
  created_by: z.string().default(''),
  created_at: z.number().default(0),
  updated_at: z.number().default(0),
})

export type IPBlockItem = z.output<typeof ipBlockItemSchema>

export const ipBlockListResponseSchema = z.object({
  items: z.array(ipBlockItemSchema).nullish().transform((v) => v ?? []),
  total: z.number().default(0),
  page: z.number().default(1),
  page_size: z.number().default(20),
})

export type IPBlockListResponse = z.output<typeof ipBlockListResponseSchema>

export const ipBlockCreateErrorSchema = z.object({
  prefix: z.string(),
  code: z.string().default(''),
  message: z.string(),
})

export type IPBlockCreateError = z.output<typeof ipBlockCreateErrorSchema>

export const ipBlockCreateResponseSchema = z.object({
  items: z.array(ipBlockItemSchema).nullish().transform((v) => v ?? []),
  errors: z.array(ipBlockCreateErrorSchema).nullish().transform((v) => v ?? []),
})

export type IPBlockCreateResponse = z.output<typeof ipBlockCreateResponseSchema>

export const unsupportedNodeSchema = z.object({
  id: z.number(),
  name: z.string(),
})

export type UnsupportedNode = z.output<typeof unsupportedNodeSchema>

export type IPBlockAutoMode = 'off' | 'observe' | 'enforce'

export const ipBlockSettingsSchema = z.object({
  auto_mode: z.enum(['off', 'observe', 'enforce']).catch('off'),
  fail_threshold: z.number().default(20),
  scan_ports: z.number().default(8),
  window_min: z.number().default(10),
  ban_min: z.number().default(60),
  auto_scope: z.enum(['node', 'all']).catch('node'),
  known_ip_days: z.number().default(30),
  ipv6_prefix: z.number().default(64),
  whitelist: z.array(z.string()).nullish().transform((v) => v ?? []),
  unsupported_nodes: z.array(unsupportedNodeSchema).nullish().transform((v) => v ?? []),
})

export type IPBlockSettings = z.output<typeof ipBlockSettingsSchema>

export const ipBlockCandidateUserSchema = z.object({
  id: z.number(),
  name: z.string(),
})

export type IPBlockCandidateUser = z.output<typeof ipBlockCandidateUserSchema>

export const ipBlockCandidateSchema = z.object({
  id: z.number(),
  prefix: z.string(),
  node_id: z.number().default(0),
  node_name: z.string().default(''),
  verdict: z.enum(['would_block', 'known_user']).catch('would_block'),
  fail_count: z.number().default(0),
  port_count: z.number().default(0),
  trigger_count: z.number().default(0),
  users: z.array(ipBlockCandidateUserSchema).nullish().transform((v) => v ?? []),
  reason: z.string().default(''),
  first_seen: z.number().default(0),
  last_seen: z.number().default(0),
})

export type IPBlockCandidate = z.output<typeof ipBlockCandidateSchema>

export const ipBlockCandidatesResponseSchema = z.object({
  items: z.array(ipBlockCandidateSchema).nullish().transform((v) => v ?? []),
  total: z.number().default(0),
  page: z.number().default(1),
  page_size: z.number().default(20),
})

export type IPBlockCandidatesResponse = z.output<typeof ipBlockCandidatesResponseSchema>

export interface IPBlockListParams {
  q?: string
  source?: string
  status?: string
  page?: number
  page_size?: number
}

export interface IPBlockCandidateListParams {
  page?: number
  page_size?: number
}

export interface CreateIPBlocksPayload {
  prefixes: string[]
  remark: string
  node_ids: number[]
  duration_min: number
}

export interface UpdateIPBlockPayload {
  remark?: string
  node_ids?: number[]
  expires_at?: number
  enabled?: boolean
}

export interface UpdateIPBlockSettingsPayload {
  auto_mode: IPBlockAutoMode
  fail_threshold: number
  scan_ports: number
  window_min: number
  ban_min: number
  auto_scope: 'node' | 'all'
  known_ip_days: number
  ipv6_prefix: 64 | 128
  whitelist: string[]
}

export const ipBlockKeys = {
  all: ['ip-blocks'] as const,
  list: (params: IPBlockListParams) => ['ip-blocks', 'list', params] as const,
  settings: ['ip-blocks', 'settings'] as const,
  candidatesAll: ['ip-blocks', 'candidates'] as const,
  candidates: (params: IPBlockCandidateListParams) => ['ip-blocks', 'candidates', params] as const,
}

export function useIPBlocks(params: IPBlockListParams) {
  return useQuery({
    queryKey: ipBlockKeys.list(params),
    queryFn: () => {
      const qs = new URLSearchParams()
      if (params.q?.trim()) qs.set('q', params.q.trim())
      if (params.source && params.source !== 'all') qs.set('source', params.source)
      if (params.status && params.status !== 'all') qs.set('status', params.status)
      if (params.page) qs.set('page', String(params.page))
      if (params.page_size) qs.set('page_size', String(params.page_size))
      const suffix = qs.toString() ? `?${qs.toString()}` : ''
      return requestJSON(`/api/ip-blocks${suffix}`, ipBlockListResponseSchema)
    },
  })
}

export function useCreateIPBlocks() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (payload: CreateIPBlocksPayload) =>
      requestJSON('/api/ip-blocks', ipBlockCreateResponseSchema, {
        method: 'POST',
        body: payload,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ipBlockKeys.all })
    },
  })
}

export function useUpdateIPBlock() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, data }: { id: number; data: UpdateIPBlockPayload }) =>
      requestJSON(`/api/ip-blocks/${id}`, ipBlockItemSchema, {
        method: 'PATCH',
        body: data,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ipBlockKeys.all })
    },
  })
}

export function useDeleteIPBlock() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) =>
      request<null>(`/api/ip-blocks/${id}`, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ipBlockKeys.all })
    },
  })
}

export function useBatchDeleteIPBlocks() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (ids: number[]) =>
      request<null>('/api/ip-blocks/batch-delete', {
        method: 'POST',
        body: { ids },
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ipBlockKeys.all })
    },
  })
}

export function useIPBlockSettings() {
  return useQuery({
    queryKey: ipBlockKeys.settings,
    queryFn: () => requestJSON('/api/ip-blocks/settings', ipBlockSettingsSchema),
  })
}

export function useUpdateIPBlockSettings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (payload: UpdateIPBlockSettingsPayload) =>
      requestJSON('/api/ip-blocks/settings', ipBlockSettingsSchema, {
        method: 'PUT',
        body: payload,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ipBlockKeys.settings })
    },
  })
}

export function useIPBlockCandidates(params: IPBlockCandidateListParams) {
  return useQuery({
    queryKey: ipBlockKeys.candidates(params),
    queryFn: () => {
      const qs = new URLSearchParams()
      if (params.page) qs.set('page', String(params.page))
      if (params.page_size) qs.set('page_size', String(params.page_size))
      const suffix = qs.toString() ? `?${qs.toString()}` : ''
      return requestJSON(`/api/ip-blocks/candidates${suffix}`, ipBlockCandidatesResponseSchema)
    },
  })
}

export function useDeleteIPBlockCandidate() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) =>
      request<null>(`/api/ip-blocks/candidates/${id}`, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ipBlockKeys.candidatesAll })
    },
  })
}

export function useClearIPBlockCandidates() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () =>
      request<null>('/api/ip-blocks/candidates', {
        method: 'DELETE',
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ipBlockKeys.candidatesAll })
    },
  })
}
