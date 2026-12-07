import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ApiError, requestJSON } from '@/api/http'
import {
  anytlsSelfSignedResponseSchema,
  deleteInboundResponseSchema,
  inboundSchema,
  nodeInboundsResponseSchema,
  realityKeypairResponseSchema,
  vlessEncKeypairResponseSchema,
  type AnyTLSSelfSignedResponse,
  type CreateInboundRequest,
  type DeleteInboundResponse,
  type Inbound,
  type NodeInboundsResponse,
  type RealityKeypairResponse,
  type UpdateInboundRequest,
  type VlessEncKeypairResponse,
} from '@/api/types'

export interface ListAllInboundsParams {
  node_id?: number
  protocol?: string
}

export const inboundKeys = {
  all: ['inbounds'] as const,
  listAll: (params: ListAllInboundsParams = {}) => ['inbounds', 'all', params] as const,
  byNode: (nodeId: number) => ['inbounds', 'node', nodeId] as const,
  detail: (id: number) => ['inbounds', 'detail', id] as const,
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

export const generateAnyTLSSelfSigned = generateTLSSelfSigned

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

export const useGenerateAnyTLSSelfSigned = useGenerateTLSSelfSigned
