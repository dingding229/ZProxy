import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { request, requestJSON } from './http'
import {
  ipBlockCandidateSchema,
  ipBlockItemSchema,
  ipBlockKeys,
} from './ipBlocks'

export const ipListASNItemSchema = z.object({
  asn: z.number(),
  name: z.string().default(''),
  prefix_count: z.number().optional(),
})

export type IPListASNItem = z.output<typeof ipListASNItemSchema>

export const ipListItemSchema = z.object({
  id: z.number(),
  name: z.string(),
  kind: z.enum(['country', 'asn', 'url']).catch('url'),
  country_codes: z.array(z.string()).nullish().transform((v) => v ?? []),
  asns: z.array(ipListASNItemSchema).nullish().transform((v) => v ?? []),
  url: z.string().default(''),
  refresh_hours: z.number().default(24),
  action: z.enum(['block', 'observe']).catch('block'),
  enabled: z.boolean().default(true),
  all_nodes: z.boolean().default(true),
  node_ids: z.array(z.number()).nullish().transform((v) => v ?? []),
  prefix_count_v4: z.number().default(0),
  prefix_count_v6: z.number().default(0),
  last_fetch_at: z.number().default(0),
  last_success_at: z.number().default(0),
  last_error: z.string().default(''),
  hit_count: z.number().default(0),
  hit_packets: z.number().default(0),
  last_hit_at: z.number().default(0),
  created_at: z.number().default(0),
  updated_at: z.number().default(0),
})

export type IPListItem = z.output<typeof ipListItemSchema>

export const ipListListResponseSchema = z.object({
  items: z.array(ipListItemSchema).nullish().transform((v) => v ?? []),
})

export const ipListUserRefSchema = z.object({
  id: z.number(),
  name: z.string(),
})

export type IPListUserRef = z.output<typeof ipListUserRefSchema>

export const ipListPreviewResponseSchema = z.object({
  prefix_count_v4: z.number().default(0),
  prefix_count_v6: z.number().default(0),
  online_ips: z.number().default(0),
  users: z.array(ipListUserRefSchema).nullish().transform((v) => v ?? []),
  user_total: z.number().default(0),
  samples: z.array(z.string()).nullish().transform((v) => v ?? []),
})

export type IPListPreviewResponse = z.output<typeof ipListPreviewResponseSchema>

export const ipListCountrySchema = z.object({
  code: z.string(),
  name: z.string(),
})

export type IPListCountry = z.output<typeof ipListCountrySchema>

const ipListCountriesResponseSchema = z.object({
  items: z.array(ipListCountrySchema).nullish().transform((v) => v ?? []),
})

const ipListASNsResponseSchema = z.object({
  items: z.array(ipListASNItemSchema).nullish().transform((v) => v ?? []),
})

export const ipListNodeStatusSchema = z.object({
  node_id: z.number(),
  node_name: z.string().default(''),
  online: z.boolean().default(false),
  supported: z.boolean().default(false),
  state: z.string().default('pending'),
  error: z.string().default(''),
  revision: z.number().default(0),
  target_revision: z.number().default(0),
  updated_at: z.number().default(0),
})

export type IPListNodeStatus = z.output<typeof ipListNodeStatusSchema>

const ipListNodesResponseSchema = z.object({
  items: z.array(ipListNodeStatusSchema).nullish().transform((v) => v ?? []),
})

export const kickedIPItemSchema = z.object({
  user_id: z.number(),
  user_name: z.string().default(''),
  ip: z.string(),
  expires_at: z.number().default(0),
})

export type KickedIPItem = z.output<typeof kickedIPItemSchema>

const kickedIPsResponseSchema = z.object({
  items: z.array(kickedIPItemSchema).nullish().transform((v) => v ?? []),
})

const lookupSubBanSchema = z.object({
  id: z.number(),
  ip: z.string(),
  reason: z.string().default(''),
  source: z.string().default('manual'),
  attempts: z.number().default(0),
  banned_at: z.number().default(0),
  expires_at: z.number().default(0),
})

const lookupListHitSchema = z.object({
  id: z.number(),
  name: z.string(),
  action: z.enum(['block', 'observe']).catch('block'),
  enabled: z.boolean().default(true),
})

export const ipBlockLookupResponseSchema = z.object({
  ip: z.string(),
  node_blocks: z.array(ipBlockItemSchema).nullish().transform((v) => v ?? []),
  lists: z.array(lookupListHitSchema).nullish().transform((v) => v ?? []),
  sub_bans: z.array(lookupSubBanSchema).nullish().transform((v) => v ?? []),
  kicks: z.array(kickedIPItemSchema).nullish().transform((v) => v ?? []),
  candidates: z.array(ipBlockCandidateSchema).nullish().transform((v) => v ?? []),
  allow: z.string().default(''),
  known_users: z.array(ipListUserRefSchema).nullish().transform((v) => v ?? []),
  asn: ipListASNItemSchema.nullish().transform((v) => v ?? null),
})

export type IPBlockLookupResponse = z.output<typeof ipBlockLookupResponseSchema>

export interface SaveIPListPayload {
  name: string
  kind: 'country' | 'asn' | 'url'
  country_codes?: string[]
  asns?: number[]
  url?: string
  refresh_hours?: number
  action: 'block' | 'observe'
  enabled: boolean
  node_ids: number[]
}

export const ipListKeys = {
  all: ['ip-lists'] as const,
  list: ['ip-lists', 'list'] as const,
  countries: ['ip-lists', 'countries'] as const,
  asns: (q: string) => ['ip-lists', 'asns', q] as const,
  nodes: ['ip-lists', 'nodes'] as const,
  kicked: ['kicked-ips'] as const,
  lookup: (ip: string) => ['ip-blocks', 'lookup', ip] as const,
}

export function useIPLists() {
  return useQuery({
    queryKey: ipListKeys.list,
    queryFn: async () => {
      const res = await requestJSON('/api/ip-lists', ipListListResponseSchema)
      return res.items
    },
  })
}

export function useCreateIPList() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (payload: SaveIPListPayload) =>
      requestJSON('/api/ip-lists', ipListItemSchema, {
        method: 'POST',
        body: payload,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ipListKeys.all })
      void qc.invalidateQueries({ queryKey: ipBlockKeys.all })
    },
  })
}

export function useUpdateIPList() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, data }: { id: number; data: Partial<SaveIPListPayload> }) =>
      requestJSON(`/api/ip-lists/${id}`, ipListItemSchema, {
        method: 'PATCH',
        body: data,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ipListKeys.all })
      void qc.invalidateQueries({ queryKey: ipBlockKeys.all })
    },
  })
}

export function useDeleteIPList() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) =>
      request<null>(`/api/ip-lists/${id}`, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ipListKeys.all })
      void qc.invalidateQueries({ queryKey: ipBlockKeys.all })
    },
  })
}

export function useRefreshIPList() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) =>
      requestJSON(`/api/ip-lists/${id}/refresh`, ipListItemSchema, {
        method: 'POST',
        body: {},
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ipListKeys.all })
    },
  })
}

export function usePreviewIPList() {
  return useMutation({
    mutationFn: (payload: SaveIPListPayload) =>
      requestJSON('/api/ip-lists/preview', ipListPreviewResponseSchema, {
        method: 'POST',
        body: payload,
      }),
  })
}

export function useIPListCountries(enabled = true) {
  return useQuery({
    queryKey: ipListKeys.countries,
    queryFn: async () => {
      const res = await requestJSON('/api/ip-lists/countries', ipListCountriesResponseSchema)
      return res.items
    },
    enabled,
    staleTime: 10 * 60_000,
  })
}

export function useIPListASNs(q: string, enabled = true) {
  return useQuery({
    queryKey: ipListKeys.asns(q),
    queryFn: async () => {
      const qs = q.trim() ? `?q=${encodeURIComponent(q.trim())}` : ''
      const res = await requestJSON(`/api/ip-lists/asns${qs}`, ipListASNsResponseSchema)
      return res.items
    },
    enabled,
    staleTime: 60_000,
  })
}

export async function lookupIPListASNsByNumbers(asns: number[]): Promise<IPListASNItem[]> {
  if (asns.length === 0) return []
  const qs = encodeURIComponent(asns.join(','))
  const res = await requestJSON(`/api/ip-lists/asns?asns=${qs}`, ipListASNsResponseSchema)
  return res.items
}

export function useIPListNodes() {
  return useQuery({
    queryKey: ipListKeys.nodes,
    queryFn: async () => {
      const res = await requestJSON('/api/ip-lists/nodes', ipListNodesResponseSchema)
      return res.items
    },
  })
}

export function useKickedIPs() {
  return useQuery({
    queryKey: ipListKeys.kicked,
    queryFn: async () => {
      const res = await requestJSON('/api/kicked-ips', kickedIPsResponseSchema)
      return res.items
    },
  })
}

export function useDeleteKickedIP() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ userId, ip }: { userId: number; ip: string }) => {
      const qs = new URLSearchParams({ user_id: String(userId), ip })
      return request<null>(`/api/kicked-ips?${qs.toString()}`, {
        method: 'DELETE',
      })
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ipListKeys.kicked })
      void qc.invalidateQueries({ queryKey: ipBlockKeys.all })
    },
  })
}

export function useIPBlockLookup(ip: string) {
  const clean = ip.trim()
  return useQuery({
    queryKey: ipListKeys.lookup(clean),
    queryFn: () =>
      requestJSON(
        `/api/ip-blocks/lookup?ip=${encodeURIComponent(clean)}`,
        ipBlockLookupResponseSchema,
      ),
    enabled: Boolean(clean),
    retry: false,
  })
}
