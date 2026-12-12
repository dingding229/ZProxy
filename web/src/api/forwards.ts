import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { requestJSON } from '@/api/http'
import { inboundKeys } from '@/api/inbounds'
import {
  okResponseSchema,
  statsTrafficResponseSchema,
  type OkResponse,
  type StatsTrafficResponse,
} from '@/api/types'
import {
  forwardConnLogsResponseSchema,
  forwardSchema,
  forwardsListResponseSchema,
  inboundRelaysResponseSchema,
  relayPortSuggestResponseSchema,
  type CreateForwardRequest,
  type CreateInboundRelaysRequest,
  type Forward,
  type ForwardConnLogsParams,
  type ForwardConnLogsResponse,
  type ForwardTrafficParams,
  type ForwardsListResponse,
  type InboundRelaysResponse,
  type ListForwardsParams,
  type RelayPortSuggestResponse,
  type UpdateForwardRequest,
} from '@/api/types/forwards'

export * from '@/api/types/forwards'

export const forwardKeys = {
  all: ['forwards'] as const,
  list: (params: ListForwardsParams = {}) => ['forwards', 'list', params] as const,
  detail: (id: number) => ['forwards', 'detail', id] as const,
  traffic: (id: number, params: ForwardTrafficParams = {}) =>
    ['forwards', 'traffic', id, params] as const,
  connLogs: (id: number, params: ForwardConnLogsParams = {}) =>
    ['forwards', 'conn-logs', id, params] as const,
  inboundRelays: (inboundId: number) => ['inbounds', 'relays', inboundId] as const,
  portSuggest: (inboundId: number, nodeIds: number[]) =>
    ['inbounds', 'relays', 'port-suggest', inboundId, nodeIds.join(',')] as const,
}

// ---------- API Functions ----------

export function listForwards(params: ListForwardsParams = {}): Promise<ForwardsListResponse> {
  const qs = new URLSearchParams()
  if (params.node_id && params.node_id > 0) qs.set('node_id', String(params.node_id))
  if (params.kind) qs.set('kind', params.kind)
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return requestJSON(`api/forwards${suffix}`, forwardsListResponseSchema)
}

export function getForward(id: number): Promise<Forward> {
  return requestJSON(`api/forwards/${id}`, forwardSchema)
}

export function createForward(req: CreateForwardRequest): Promise<Forward> {
  return requestJSON('api/forwards', forwardSchema, {
    method: 'POST',
    body: req,
  })
}

export function updateForward(id: number, req: UpdateForwardRequest): Promise<Forward> {
  return requestJSON(`api/forwards/${id}`, forwardSchema, {
    method: 'PUT',
    body: req,
  })
}

export function deleteForward(id: number): Promise<OkResponse> {
  return requestJSON(`api/forwards/${id}`, okResponseSchema, {
    method: 'DELETE',
    body: {},
  })
}

export function setForwardEnabled(id: number, enabled: boolean): Promise<Forward> {
  return requestJSON(`api/forwards/${id}/${enabled ? 'enable' : 'disable'}`, forwardSchema, {
    method: 'POST',
    body: {},
  })
}

export function getForwardTraffic(
  id: number,
  params: ForwardTrafficParams = {},
): Promise<StatsTrafficResponse> {
  const qs = new URLSearchParams()
  if (params.from !== undefined) qs.set('from', String(params.from))
  if (params.to !== undefined) qs.set('to', String(params.to))
  if (params.granularity) qs.set('granularity', params.granularity)
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return requestJSON(`api/forwards/${id}/traffic${suffix}`, statsTrafficResponseSchema)
}

export function listForwardConnLogs(
  id: number,
  params: ForwardConnLogsParams = {},
): Promise<ForwardConnLogsResponse> {
  const qs = new URLSearchParams()
  if (params.before_id !== undefined && params.before_id > 0) {
    qs.set('before_id', String(params.before_id))
  }
  if (params.limit !== undefined && params.limit > 0) {
    qs.set('limit', String(params.limit))
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return requestJSON(`api/forwards/${id}/conn-logs${suffix}`, forwardConnLogsResponseSchema)
}

// ---------- F1b Relay Entry API Functions ----------

export function listInboundRelays(inboundId: number): Promise<InboundRelaysResponse> {
  return requestJSON(`api/inbounds/${inboundId}/relays`, inboundRelaysResponseSchema)
}

export function createInboundRelays(
  inboundId: number,
  req: CreateInboundRelaysRequest,
): Promise<InboundRelaysResponse> {
  return requestJSON(`api/inbounds/${inboundId}/relays`, inboundRelaysResponseSchema, {
    method: 'POST',
    body: req,
  })
}

export function createChainedRelays(
  upstreamForwardId: number,
  req: CreateInboundRelaysRequest,
): Promise<InboundRelaysResponse> {
  return requestJSON(`api/forwards/${upstreamForwardId}/relays`, inboundRelaysResponseSchema, {
    method: 'POST',
    body: req,
  })
}

export function suggestInboundRelayPorts(
  inboundId: number,
  nodeIds: number[],
): Promise<RelayPortSuggestResponse> {
  const qs = new URLSearchParams()
  if (nodeIds.length > 0) qs.set('node_ids', nodeIds.join(','))
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return requestJSON(
    `api/inbounds/${inboundId}/relays/port-suggest${suffix}`,
    relayPortSuggestResponseSchema,
  )
}

export function convertForwardToRelay(forwardId: number, inboundId: number): Promise<Forward> {
  return requestJSON(`api/forwards/${forwardId}/convert-to-relay`, forwardSchema, {
    method: 'POST',
    body: { inbound_id: inboundId },
  })
}

// ---------- TanStack Query Hooks ----------

export function useForwards(
  params: ListForwardsParams = {},
  options?: { enabled?: boolean; refetchInterval?: number | false },
) {
  return useQuery({
    queryKey: forwardKeys.list(params),
    queryFn: () => listForwards(params),
    enabled: options?.enabled ?? true,
    refetchInterval: options?.refetchInterval ?? 30_000,
  })
}

export function useForward(
  id: number,
  options?: { enabled?: boolean; refetchInterval?: number | false },
) {
  return useQuery({
    queryKey: forwardKeys.detail(id),
    queryFn: () => getForward(id),
    enabled: (options?.enabled ?? true) && Number.isInteger(id) && id > 0,
    refetchInterval: options?.refetchInterval ?? 10_000,
  })
}

export function useForwardTraffic(
  id: number,
  params: ForwardTrafficParams = {},
  options?: { enabled?: boolean },
) {
  return useQuery({
    queryKey: forwardKeys.traffic(id, params),
    queryFn: () => getForwardTraffic(id, params),
    enabled: (options?.enabled ?? true) && Number.isInteger(id) && id > 0,
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
  })
}

export function useForwardConnLogs(
  id: number,
  params: ForwardConnLogsParams = {},
  options?: { enabled?: boolean },
) {
  return useQuery({
    queryKey: forwardKeys.connLogs(id, params),
    queryFn: () => listForwardConnLogs(id, params),
    enabled: (options?.enabled ?? true) && Number.isInteger(id) && id > 0,
  })
}

export function useInboundRelays(inboundId: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: forwardKeys.inboundRelays(inboundId),
    queryFn: () => listInboundRelays(inboundId),
    enabled: (options?.enabled ?? true) && Number.isInteger(inboundId) && inboundId > 0,
    refetchInterval: 30_000,
  })
}

export function useRelayPortSuggest(
  inboundId: number,
  nodeIds: number[],
  options?: { enabled?: boolean },
) {
  return useQuery({
    queryKey: forwardKeys.portSuggest(inboundId, nodeIds),
    queryFn: () => suggestInboundRelayPorts(inboundId, nodeIds),
    enabled:
      (options?.enabled ?? true) &&
      Number.isInteger(inboundId) &&
      inboundId > 0 &&
      nodeIds.length > 0,
    staleTime: 10_000,
    retry: false,
  })
}

export function useCreateForward() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: CreateForwardRequest) => createForward(req),
    onSuccess: (created) => {
      qc.setQueryData(forwardKeys.detail(created.id), created)
      void qc.invalidateQueries({ queryKey: forwardKeys.all })
      void qc.invalidateQueries({ queryKey: inboundKeys.all })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['nodes', created.node_id] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useUpdateForward(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: UpdateForwardRequest) => updateForward(id, req),
    onSuccess: (updated) => {
      qc.setQueryData(forwardKeys.detail(id), updated)
      void qc.invalidateQueries({ queryKey: forwardKeys.all })
      void qc.invalidateQueries({ queryKey: inboundKeys.all })
      void qc.invalidateQueries({ queryKey: ['nodes', updated.node_id] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useDeleteForward() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (params: { id: number; nodeId?: number; relayInboundId?: number | null }) =>
      deleteForward(params.id),
    onSuccess: (_res, { id, nodeId, relayInboundId }) => {
      qc.removeQueries({ queryKey: forwardKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: forwardKeys.all })
      void qc.invalidateQueries({ queryKey: inboundKeys.all })
      if (relayInboundId) {
        void qc.invalidateQueries({ queryKey: forwardKeys.inboundRelays(relayInboundId) })
      }
      if (nodeId) {
        void qc.invalidateQueries({ queryKey: ['nodes', nodeId] })
      }
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useSetForwardEnabled() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (params: { id: number; enabled: boolean }) =>
      setForwardEnabled(params.id, params.enabled),
    onSuccess: (updated) => {
      qc.setQueryData(forwardKeys.detail(updated.id), updated)
      void qc.invalidateQueries({ queryKey: forwardKeys.all })
      void qc.invalidateQueries({ queryKey: inboundKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useCreateInboundRelays(inboundId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: CreateInboundRelaysRequest) => createInboundRelays(inboundId, req),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: forwardKeys.all })
      void qc.invalidateQueries({ queryKey: forwardKeys.inboundRelays(inboundId) })
      void qc.invalidateQueries({ queryKey: inboundKeys.all })
      void qc.invalidateQueries({ queryKey: inboundKeys.detail(inboundId) })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useCreateChainedRelays(upstreamForwardId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: CreateInboundRelaysRequest) => createChainedRelays(upstreamForwardId, req),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: forwardKeys.all })
      void qc.invalidateQueries({ queryKey: inboundKeys.all })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useConvertForwardToRelay() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (params: { forwardId: number; inboundId: number }) =>
      convertForwardToRelay(params.forwardId, params.inboundId),
    onSuccess: (updated) => {
      qc.setQueryData(forwardKeys.detail(updated.id), updated)
      void qc.invalidateQueries({ queryKey: forwardKeys.all })
      void qc.invalidateQueries({ queryKey: inboundKeys.all })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}
