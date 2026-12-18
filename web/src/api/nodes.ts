import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CREATE_NODE_TIMEOUT_MS } from '@/lib/requestTimeout'
import { request, requestJSON } from './http'
import {
  nodeMetricsResponseSchema,
  resyncNodeResponseSchema,
  type NodeMetricsResponse,
  type ResyncNodeResponse,
} from './types'
import {
  isUpgradeInProgress,
  type AgentReleaseCheckResponse,
  type AgentReleasesResponse,
  type AgentUpgrade,
  type BatchUpgradeResponse,
  type CreateNodeResponse,
  type NodeDiagCacheResponse,
  type NodeDiagResult,
  type NodeItem,
  type NodeQuotaPatch,
  type NodeQuotaReport,
  type NodeStatusResponse,
  type NodeUpgradeResponse,
  type RelayAddressDetectReq,
  type RelayAddressDetectResponse,
  type ResetTokenResponse,
} from './types/nodes'

export * from './types/nodes'

export const nodeKeys = {
  all: ['nodes'] as const,
  detail: (id: number) => ['nodes', id] as const,
  status: (id: number) => ['nodes', id, 'status'] as const,
  metrics: (id: number, minutes: number) => ['nodes', id, 'metrics', minutes] as const,
  quota: (id: number) => ['nodes', id, 'quota'] as const,
  upgrade: (id: number) => ['nodes', id, 'upgrade'] as const,
  diag: (id: number) => ['nodes', id, 'diag'] as const,
  releases: ['agent-releases'] as const,
}

export const nodesApi = {
  listNodes(signal?: AbortSignal) {
    return request<{ nodes: NodeItem[]; batch_upgrade_active?: boolean }>('api/nodes', { signal })
  },
  getNode(id: number, signal?: AbortSignal) {
    return request<NodeItem>(`api/nodes/${id}`, { signal })
  },
  createNode(
    name: string,
    address: string,
    extra?: { country_code?: string; egress_ips?: string } & NodeQuotaPatch,
    options?: { signal?: AbortSignal; timeoutMs?: number },
  ) {
    return request<CreateNodeResponse>('api/nodes', {
      method: 'POST',
      body: { name, address, ...extra },
      signal: options?.signal,
      timeoutMs: options?.timeoutMs ?? CREATE_NODE_TIMEOUT_MS,
    })
  },
  updateNode(
    id: number,
    data: {
      name?: string
      address?: string
      relay_address?: string
      egress_ips?: string
      country_code?: string
      enabled?: boolean
      sort?: number
      route_set_id?: number
    } & NodeQuotaPatch,
  ) {
    return request<NodeItem>(`api/nodes/${id}`, {
      method: 'PUT',
      body: data,
    })
  },
  getNodeQuota(id: number) {
    return request<NodeQuotaReport>(`api/nodes/${id}/quota`)
  },
  resetNodeQuota(id: number) {
    return request<NodeQuotaReport>(`api/nodes/${id}/quota/reset`, {
      method: 'POST',
      body: {},
    })
  },
  deleteNode(id: number) {
    return request<{ ok: boolean }>(`api/nodes/${id}`, {
      method: 'DELETE',
      body: {},
    })
  },
  reorderNodes(ids: number[]) {
    return request<{ ok: boolean; updated: number }>('api/nodes/reorder', {
      method: 'PUT',
      body: { ids },
    })
  },
  resetNodeToken(id: number) {
    return request<ResetTokenResponse>(`api/nodes/${id}/token`, {
      method: 'POST',
      body: {},
    })
  },
  getNodeStatus(id: number) {
    return request<NodeStatusResponse>(`api/nodes/${id}/status`)
  },
  getNodeMetrics(id: number, minutes = 60, signal?: AbortSignal): Promise<NodeMetricsResponse> {
    return requestJSON(`api/nodes/${id}/metrics?minutes=${minutes}`, nodeMetricsResponseSchema, {
      signal,
    })
  },
  resyncNode(id: number): Promise<ResyncNodeResponse> {
    return requestJSON(`api/nodes/${id}/resync`, resyncNodeResponseSchema, {
      method: 'POST',
      body: {},
    })
  },
  detectRelayAddress(
    id: number,
    body?: RelayAddressDetectReq,
    signal?: AbortSignal,
  ): Promise<RelayAddressDetectResponse> {
    return request<RelayAddressDetectResponse>(`api/nodes/${id}/relay-address/detect`, {
      method: 'POST',
      body: body ?? {},
      signal,
    })
  },
  listAgentReleases() {
    return request<AgentReleasesResponse>('api/agent-releases')
  },
  checkAgentReleases() {
    return request<AgentReleaseCheckResponse>('api/agent-releases/check', {
      method: 'POST',
      body: {},
    })
  },
  getNodeUpgrade(id: number) {
    return request<NodeUpgradeResponse>(`api/nodes/${id}/upgrade`)
  },
  triggerNodeUpgrade(id: number, version: string) {
    return request<AgentUpgrade>(`api/nodes/${id}/upgrade`, {
      method: 'POST',
      body: { version },
    })
  },
  cancelUpgrade(upgradeID: number, reason?: string) {
    return request<NodeUpgradeResponse>(`api/upgrades/${upgradeID}/cancel`, {
      method: 'POST',
      body: reason ? { reason } : {},
    })
  },
  batchUpgradeNodes(nodeIDs: number[], version?: string) {
    return request<BatchUpgradeResponse>('api/nodes/upgrade-batch', {
      method: 'POST',
      body: { node_ids: nodeIDs, version: version ?? '' },
    })
  },
  getNodeDiag(id: number) {
    return request<NodeDiagCacheResponse>(`api/nodes/${id}/diag`)
  },
  runNodeDiag(id: number, checks?: string[]) {
    return request<NodeDiagResult>(`api/nodes/${id}/diag`, {
      method: 'POST',
      body: checks && checks.length > 0 ? { checks } : {},
    })
  },
}

export function useNodes() {
  return useQuery({
    queryKey: nodeKeys.all,
    queryFn: async ({ signal }) => {
      const res = await nodesApi.listNodes(signal)
      return (res.nodes ?? []).map((node) => ({ ...node, batchActive: res.batch_upgrade_active }))
    },
    refetchInterval: (query) => {
      const list = query.state.data
      if (Array.isArray(list) && list.some((n) => isUpgradeInProgress(n.upgrade_state))) {
        return 3_000
      }
      return 10_000
    },
  })
}

export function useAgentReleases() {
  return useQuery({
    queryKey: nodeKeys.releases,
    queryFn: () => nodesApi.listAgentReleases(),
    staleTime: 30_000,
  })
}

export function useCheckAgentReleases() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => nodesApi.checkAgentReleases(),
    onSuccess: (res) => {
      qc.setQueryData<AgentReleasesResponse>(nodeKeys.releases, {
        releases: res.releases ?? [],
        latest: res.latest ?? '',
      })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useNodeUpgrade(id: number) {
  return useQuery({
    queryKey: nodeKeys.upgrade(id),
    queryFn: () => nodesApi.getNodeUpgrade(id),
    enabled: Number.isInteger(id) && id > 0,
    refetchInterval: (query) => {
      const st = query.state.data?.upgrade?.state
      return isUpgradeInProgress(st) ? 2_000 : 60_000
    },
  })
}

export function useTriggerNodeUpgrade(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationKey: nodeKeys.upgrade(id),
    mutationFn: (version: string) => nodesApi.triggerNodeUpgrade(id, version),
    onSuccess: (upgrade) => {
      qc.setQueryData<NodeUpgradeResponse>(nodeKeys.upgrade(id), { upgrade })
      void qc.invalidateQueries({ queryKey: nodeKeys.upgrade(id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useCancelNodeUpgrade(nodeID: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ upgradeID, reason }: { upgradeID: number; reason?: string }) =>
      nodesApi.cancelUpgrade(upgradeID, reason),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: nodeKeys.upgrade(nodeID) })
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(nodeID) })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useBatchUpgradeNodes() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ nodeIDs, version }: { nodeIDs: number[]; version?: string }) =>
      nodesApi.batchUpgradeNodes(nodeIDs, version),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
      return qc.invalidateQueries({ queryKey: nodeKeys.all })
    },
  })
}

export function useNode(
  id: number,
  options?: { enabled?: boolean; refetchInterval?: number | false },
) {
  return useQuery({
    queryKey: nodeKeys.detail(id),
    queryFn: ({ signal }) => nodesApi.getNode(id, signal),
    enabled: (options?.enabled ?? true) && Number.isInteger(id) && id > 0,
    refetchInterval: options?.refetchInterval ?? 10_000,
  })
}

export function useNodeStatus(id: number) {
  return useQuery({
    queryKey: nodeKeys.status(id),
    queryFn: () => nodesApi.getNodeStatus(id),
    refetchInterval: 5_000,
  })
}

export function useNodeMetrics(
  id: number,
  minutes = 60,
  options?: { enabled?: boolean; refetchInterval?: number | false },
) {
  return useQuery({
    queryKey: nodeKeys.metrics(id, minutes),
    queryFn: ({ signal }) => nodesApi.getNodeMetrics(id, minutes, signal),
    enabled: (options?.enabled ?? true) && Number.isInteger(id) && id > 0,
    refetchInterval: options?.refetchInterval ?? 15_000,
  })
}

export function useResyncNode(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => nodesApi.resyncNode(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.status(id) })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useCreateNode() {
  const qc = useQueryClient()
  return useMutation({
    retry: false,
    mutationFn: ({
      name,
      address,
      signal,
      ...extra
    }: { name: string; address: string; country_code?: string; signal?: AbortSignal } & NodeQuotaPatch) =>
      nodesApi.createNode(name, address, extra, { signal }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useUpdateNode(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (
      data: {
        name?: string
        address?: string
        relay_address?: string
        egress_ips?: string
        country_code?: string
        enabled?: boolean
        sort?: number
        route_set_id?: number
      } & NodeQuotaPatch,
    ) => nodesApi.updateNode(id, data),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.quota(id) })
      void qc.invalidateQueries({ queryKey: ['inbounds'] })
      void qc.invalidateQueries({ queryKey: ['forwards'] })
      void qc.invalidateQueries({ queryKey: ['route-sets'] })
      void qc.invalidateQueries({ queryKey: ['outbounds'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useNodeQuota(id: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: nodeKeys.quota(id),
    queryFn: () => nodesApi.getNodeQuota(id),
    enabled: (options?.enabled ?? true) && Number.isInteger(id) && id > 0,
    refetchInterval: 30_000,
  })
}

export function useResetNodeQuota(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => nodesApi.resetNodeQuota(id),
    onSuccess: (rep) => {
      qc.setQueryData(nodeKeys.quota(id), rep)
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useDeleteNode() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) => nodesApi.deleteNode(id),
    onSuccess: (_res, id) => {
      qc.removeQueries({ queryKey: nodeKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['inbounds'] })
      void qc.invalidateQueries({ queryKey: ['forwards'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useResetNodeToken(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => nodesApi.resetNodeToken(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useNodeDiag(id: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: nodeKeys.diag(id),
    queryFn: () => nodesApi.getNodeDiag(id),
    enabled: (options?.enabled ?? true) && Number.isInteger(id) && id > 0,
    staleTime: 10_000,
  })
}

export function useReorderNodes() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (ids: number[]) => nodesApi.reorderNodes(ids),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['probe-matrix'] })
      void qc.invalidateQueries({ queryKey: ['traffic'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useRunNodeDiag(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (checks?: string[]) => nodesApi.runNodeDiag(id, checks),
    onSuccess: (res) => {
      qc.setQueryData<NodeDiagCacheResponse>(nodeKeys.diag(id), {
        cached: true,
        result: res,
      })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}
