import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { ApiError, requestJSON } from '@/api/http'
import {
  anytlsSelfSignedResponseSchema,
  deleteInboundResponseSchema,
  inboundSchema,
  inboundSocksAccountsResponseSchema,
  nodeInboundsResponseSchema,
  realityKeypairResponseSchema,
  vlessEncKeypairResponseSchema,
  type AnyTLSSelfSignedResponse,
  type CreateInboundRequest,
  type DeleteInboundResponse,
  type Inbound,
  type InboundSocksAccountsResponse,
  type ListAllInboundsParams,
  type NodeInboundsResponse,
  type RealityKeypairResponse,
  type UpdateInboundRequest,
  type VlessEncKeypairResponse,
} from '@/api/types/inbounds'

export * from '@/api/types/inbounds'

export const inboundKeys = {
  all: ['inbounds'] as const,
  listAll: (params: ListAllInboundsParams = {}) => ['inbounds', 'all', params] as const,
  byNode: (nodeId: number) => ['inbounds', 'node', nodeId] as const,
  detail: (id: number) => ['inbounds', 'detail', id] as const,
  socksAccounts: (id: number) => ['inbounds', 'socks-accounts', id] as const,
}

// ---------- API Functions ----------

export function listAllInbounds(params: ListAllInboundsParams = {}): Promise<NodeInboundsResponse> {
  const qs = new URLSearchParams()
  if (params.node_id && params.node_id > 0) qs.set('node_id', String(params.node_id))
  if (params.protocol) qs.set('protocol', params.protocol)
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return requestJSON(`api/inbounds${suffix}`, nodeInboundsResponseSchema)
}

export function listNodeInbounds(nodeId: number): Promise<NodeInboundsResponse> {
  return requestJSON(`api/nodes/${nodeId}/inbounds`, nodeInboundsResponseSchema)
}

export function getInbound(id: number): Promise<Inbound> {
  return requestJSON(`api/inbounds/${id}`, inboundSchema)
}

export function listInboundSocksAccounts(id: number): Promise<InboundSocksAccountsResponse> {
  return requestJSON(`api/inbounds/${id}/socks-accounts`, inboundSocksAccountsResponseSchema)
}

export function createInbound(nodeId: number, req: CreateInboundRequest): Promise<Inbound> {
  return requestJSON(`api/nodes/${nodeId}/inbounds`, inboundSchema, {
    method: 'POST',
    body: req,
  })
}

export function updateInbound(id: number, req: UpdateInboundRequest): Promise<Inbound> {
  return requestJSON(`api/inbounds/${id}`, inboundSchema, {
    method: 'PUT',
    body: req,
  })
}

export function deleteInbound(id: number): Promise<DeleteInboundResponse> {
  return requestJSON(`api/inbounds/${id}`, deleteInboundResponseSchema, {
    method: 'DELETE',
    body: {},
  })
}

export function generateRealityKeypair(): Promise<RealityKeypairResponse> {
  return requestJSON('api/inbounds/reality-keypair', realityKeypairResponseSchema, {
    method: 'POST',
    body: {},
  })
}

export function generateVlessEncKeypair(
  mode: 'x25519' | 'mlkem768' = 'x25519',
): Promise<VlessEncKeypairResponse> {
  return requestJSON('api/inbounds/vless-enc-keypair', vlessEncKeypairResponseSchema, {
    method: 'POST',
    body: { mode },
  })
}

export async function generateTLSSelfSigned(serverName: string): Promise<AnyTLSSelfSignedResponse> {
  try {
    return await requestJSON('api/inbounds/tls-selfsigned', anytlsSelfSignedResponseSchema, {
      method: 'POST',
      body: { server_name: serverName },
    })
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      return requestJSON('api/inbounds/anytls-selfsigned', anytlsSelfSignedResponseSchema, {
        method: 'POST',
        body: { server_name: serverName },
      })
    }
    throw err
  }
}

export interface RandomPortResponse {
  port: number
  end_port: number
  count: number
  network: 'tcp' | 'udp' | 'tcp+udp'
  checked?: 'bind' | 'scan' | 'none'
  warning?: string
}

export interface PortCheckConflict {
  port: number
  proto: string
  reason: string
  process?: string
  kind?: string
  error?: string
}

export interface PortCheckResponse {
  available: boolean
  checked: 'bind' | 'scan' | 'none' | 'db'
  message?: string
  warning?: string
  conflicts?: PortCheckConflict[]
}

export async function getRandomNodePort(
  nodeId: number,
  params: {
    network: 'tcp' | 'udp' | 'tcp+udp'
    listen?: string
    count?: number
    exclude_inbound_id?: number
    exclude_forward_id?: number
  },
): Promise<RandomPortResponse> {
  const qs = new URLSearchParams()
  qs.set('network', params.network)
  if (params.listen && params.listen.trim()) qs.set('listen', params.listen.trim())
  if (params.count && params.count > 1) qs.set('count', String(params.count))
  if (params.exclude_inbound_id && params.exclude_inbound_id > 0) {
    qs.set('exclude_inbound_id', String(params.exclude_inbound_id))
  }
  if (params.exclude_forward_id && params.exclude_forward_id > 0) {
    qs.set('exclude_forward_id', String(params.exclude_forward_id))
  }
  return requestJSON(
    `api/nodes/${nodeId}/random-port?${qs.toString()}`,
    z.object({
      port: z.number().int(),
      end_port: z.number().int(),
      count: z.number().int(),
      network: z.enum(['tcp', 'udp', 'tcp+udp']),
      checked: z.enum(['bind', 'scan', 'none']).optional(),
      warning: z.string().optional(),
    }),
  )
}

export async function checkNodePort(
  nodeId: number,
  params: {
    network: 'tcp' | 'udp' | 'tcp+udp'
    listen?: string
    port: number
    end_port?: number
    exclude_inbound_id?: number
    exclude_forward_id?: number
  },
  signal?: AbortSignal,
): Promise<PortCheckResponse> {
  const qs = new URLSearchParams()
  qs.set('network', params.network)
  qs.set('port', String(params.port))
  if (params.end_port && params.end_port > params.port) {
    qs.set('end_port', String(params.end_port))
  }
  if (params.listen && params.listen.trim()) qs.set('listen', params.listen.trim())
  if (params.exclude_inbound_id && params.exclude_inbound_id > 0) {
    qs.set('exclude_inbound_id', String(params.exclude_inbound_id))
  }
  if (params.exclude_forward_id && params.exclude_forward_id > 0) {
    qs.set('exclude_forward_id', String(params.exclude_forward_id))
  }
  return requestJSON(
    `api/nodes/${nodeId}/check-port?${qs.toString()}`,
    z.object({
      available: z.boolean(),
      checked: z.enum(['bind', 'scan', 'none', 'db']),
      message: z.string().optional(),
      warning: z.string().optional(),
      conflicts: z
        .array(
          z.object({
            port: z.number().int(),
            proto: z.string(),
            reason: z.string(),
            process: z.string().optional(),
            kind: z.string().optional(),
            error: z.string().optional(),
          }),
        )
        .optional(),
    }),
    { signal },
  )
}

export async function reorderInbounds(
  nodeId: number,
  ids: number[],
): Promise<{ ok: boolean; changed: boolean }> {
  return requestJSON(
    'api/inbounds/reorder',
    z.object({ ok: z.boolean(), changed: z.boolean() }),
    {
      method: 'PUT',
      body: { node_id: nodeId, ids },
    },
  )
}

// ---------- TanStack Query Hooks ----------

export function useAllInbounds(
  params: ListAllInboundsParams = {},
  options?: { enabled?: boolean },
) {
  return useQuery({
    queryKey: inboundKeys.listAll(params),
    queryFn: () => listAllInbounds(params),
    enabled: options?.enabled ?? true,
  })
}

export function useNodeInbounds(nodeId: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: inboundKeys.byNode(nodeId),
    queryFn: () => listNodeInbounds(nodeId),
    enabled: (options?.enabled ?? true) && Number.isInteger(nodeId) && nodeId > 0,
  })
}

export function useInboundSocksAccounts(id: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: inboundKeys.socksAccounts(id),
    queryFn: () => listInboundSocksAccounts(id),
    enabled: (options?.enabled ?? true) && Number.isInteger(id) && id > 0,
  })
}

export function useInbound(id: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: inboundKeys.detail(id),
    queryFn: () => getInbound(id),
    enabled: (options?.enabled ?? true) && Number.isInteger(id) && id > 0,
  })
}

export function useCreateInbound(nodeId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: CreateInboundRequest) => createInbound(nodeId, req),
    onSuccess: (created) => {
      qc.setQueryData(inboundKeys.detail(created.id), created)
      void qc.invalidateQueries({ queryKey: inboundKeys.all })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['nodes', nodeId] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useUpdateInbound(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: UpdateInboundRequest) => updateInbound(id, req),
    onSuccess: (updated) => {
      qc.setQueryData(inboundKeys.detail(id), updated)
      void qc.invalidateQueries({ queryKey: inboundKeys.all })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['nodes', updated.node_id] })
      void qc.invalidateQueries({ queryKey: ['forwards'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useReorderInbounds() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ nodeId, ids }: { nodeId: number; ids: number[] }) =>
      reorderInbounds(nodeId, ids),
    onSuccess: (_res, vars) => {
      void qc.invalidateQueries({ queryKey: inboundKeys.all })
      void qc.invalidateQueries({ queryKey: inboundKeys.byNode(vars.nodeId) })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['nodes', vars.nodeId] })
      void qc.invalidateQueries({ queryKey: ['forwards'] })
      void qc.invalidateQueries({ queryKey: ['plans'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useDeleteInbound() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (params: { id: number; nodeId?: number }) => deleteInbound(params.id),
    onSuccess: (_res, { id, nodeId }) => {
      qc.removeQueries({ queryKey: inboundKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: inboundKeys.all })
      if (nodeId) {
        void qc.invalidateQueries({ queryKey: ['nodes', nodeId] })
      }
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['forwards'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useGenerateRealityKeypair() {
  return useMutation({
    mutationFn: generateRealityKeypair,
  })
}

export function useGenerateVlessEncKeypair() {
  return useMutation({
    mutationFn: (mode: 'x25519' | 'mlkem768' = 'x25519') => generateVlessEncKeypair(mode),
  })
}

export function formatInboundDeleteError(err: unknown, fallback = '删除入站失败'): string {
  if (!(err instanceof ApiError)) {
    return err instanceof Error ? err.message : fallback
  }
  if (err.code === 'inbound_in_use') {
    const data = err.data as
      | {
          referencing_inbounds?: Array<{ id?: number; tag?: string }>
          error?: { refs?: Array<{ id?: number; tag?: string }> }
        }
      | undefined
    const refs = data?.referencing_inbounds ?? data?.error?.refs ?? []
    const labels = refs
      .map((r) => (r.tag ? r.tag : r.id ? `#${r.id}` : ''))
      .filter(Boolean)
    if (labels.length > 0) {
      return `无法删除：该入站正被 XHTTP 上下行分离入站引用（${labels.join('、')}），请先解除绑定后再删除`
    }
    return '无法删除：该入站正被其他 XHTTP 上下行分离入站引用，请先解除绑定后再删除'
  }
  return err.message || fallback
}

export function useGenerateTLSSelfSigned() {
  return useMutation({
    mutationFn: (serverName: string) => generateTLSSelfSigned(serverName),
  })
}
