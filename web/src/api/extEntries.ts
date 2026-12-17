import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { requestJSON } from './http'
import { forwardChainHopSchema } from './types/forwards'

export const extEntrySchema = z.object({
  id: z.number().int(),
  inbound_id: z.number().int().nullish(),
  forward_id: z.number().int().nullish(),
  name: z.string(),
  host: z.string(),
  port: z.number().int(),
  source_ips: z.string().optional().default(''),
  enabled: z.boolean(),
  remark: z.string().optional().default(''),
  created_at: z.number().int().default(0),
  updated_at: z.number().int().default(0),
  sub_node_id: z.number().int().optional().default(0),
  landing_inbound_id: z.number().int().optional().default(0),
  landing_inbound_name: z.string().optional().default(''),
  landing_inbound_port: z.number().int().optional().default(0),
  landing_inbound_port_end: z.number().int().optional().default(0),
  landing_inbound_protocol: z.string().optional().default(''),
  landing_node_id: z.number().int().optional().default(0),
  landing_node_name: z.string().optional().default(''),
  target_node_id: z.number().int().optional().default(0),
  target_node_name: z.string().optional().default(''),
  target_node_address: z.string().optional().default(''),
  target_node_relay_address: z.string().optional().default(''),
  target_node_reported_ipv4: z.string().optional().default(''),
  target_node_reported_ipv6: z.string().optional().default(''),
  target_forward_name: z.string().optional().default(''),
  target_listen_port: z.number().int().optional().default(0),
  target_public_port: z.number().int().optional().default(0),
  target_network: z.string().optional().default('tcp'),
  port_span: z.number().int().optional().default(1),
  port_end: z.number().int().optional().default(0),
  user_id: z
    .number()
    .int()
    .nullish()
    .transform((v) => (v && v > 0 ? v : null)),
  user_name: z.string().optional().default(''),
  user_port: z.number().int().optional().default(0),
  user_port_unassigned: z.boolean().optional().default(false),
  effective_enabled: z.boolean().optional().default(false),
  chain: z
    .array(forwardChainHopSchema)
    .nullish()
    .transform((v) => v ?? []),
})

export type ExtEntry = z.infer<typeof extEntrySchema>

const extEntriesListSchema = z.object({
  ext_entries: z
    .array(extEntrySchema)
    .nullish()
    .transform((v) => v ?? []),
})

const extEntrySingleSchema = z.object({
  ext_entry: extEntrySchema,
})

const okSchema = z.object({
  ok: z.boolean(),
})

export interface ExtEntryWriteInput {
  name: string
  host: string
  port: number
  user_id?: number | null
  source_ips?: string
  enabled?: boolean
  remark?: string
}

export const extEntryKeys = {
  all: ['ext-entries'] as const,
  byInbound: (inboundId: number) => ['ext-entries', 'inbound', inboundId] as const,
  byForward: (forwardId: number) => ['ext-entries', 'forward', forwardId] as const,
}

export function useInboundExtEntries(inboundId: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: extEntryKeys.byInbound(inboundId),
    queryFn: async () => {
      const res = await requestJSON(`api/inbounds/${inboundId}/ext-entries`, extEntriesListSchema)
      return res.ext_entries
    },
    enabled: (options?.enabled ?? true) && inboundId > 0,
  })
}

export function useForwardExtEntries(forwardId: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: extEntryKeys.byForward(forwardId),
    queryFn: async () => {
      const res = await requestJSON(`api/forwards/${forwardId}/ext-entries`, extEntriesListSchema)
      return res.ext_entries
    },
    enabled: (options?.enabled ?? true) && forwardId > 0,
  })
}

export function invalidateExtEntryRelated(qc: ReturnType<typeof useQueryClient>) {
  void qc.invalidateQueries({ queryKey: extEntryKeys.all })
  void qc.invalidateQueries({ queryKey: ['sub-nodes'] })
  void qc.invalidateQueries({ queryKey: ['inbounds'] })
  void qc.invalidateQueries({ queryKey: ['forwards'] })
  void qc.invalidateQueries({ queryKey: ['stats'] })
}

export async function createInboundExtEntryAPI(inboundId: number, input: ExtEntryWriteInput) {
  const res = await requestJSON(`api/inbounds/${inboundId}/ext-entries`, extEntrySingleSchema, {
    method: 'POST',
    body: input,
  })
  return res.ext_entry
}

export async function createForwardExtEntryAPI(forwardId: number, input: ExtEntryWriteInput) {
  const res = await requestJSON(`api/forwards/${forwardId}/ext-entries`, extEntrySingleSchema, {
    method: 'POST',
    body: input,
  })
  return res.ext_entry
}

export async function updateExtEntryAPI(id: number, input: Partial<ExtEntryWriteInput>) {
  const res = await requestJSON(`api/ext-entries/${id}`, extEntrySingleSchema, {
    method: 'PUT',
    body: input,
  })
  return res.ext_entry
}

export async function deleteExtEntryAPI(id: number) {
  return requestJSON(`api/ext-entries/${id}`, okSchema, { method: 'DELETE' })
}

export function useCreateInboundExtEntry(inboundId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (input: ExtEntryWriteInput) => {
      const res = await requestJSON(`api/inbounds/${inboundId}/ext-entries`, extEntrySingleSchema, {
        method: 'POST',
        body: input,
      })
      return res.ext_entry
    },
    onSuccess: () => invalidateExtEntryRelated(qc),
  })
}

export function useCreateForwardExtEntry(forwardId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (input: ExtEntryWriteInput) => {
      const res = await requestJSON(`api/forwards/${forwardId}/ext-entries`, extEntrySingleSchema, {
        method: 'POST',
        body: input,
      })
      return res.ext_entry
    },
    onSuccess: () => invalidateExtEntryRelated(qc),
  })
}

export function useUpdateExtEntry() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async ({ id, input }: { id: number; input: Partial<ExtEntryWriteInput> }) => {
      const res = await requestJSON(`api/ext-entries/${id}`, extEntrySingleSchema, {
        method: 'PUT',
        body: input,
      })
      return res.ext_entry
    },
    onSuccess: () => invalidateExtEntryRelated(qc),
  })
}

export function useDeleteExtEntry() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (id: number) => {
      return requestJSON(`api/ext-entries/${id}`, okSchema, { method: 'DELETE' })
    },
    onSuccess: () => invalidateExtEntryRelated(qc),
  })
}
