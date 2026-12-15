import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { requestJSON } from '@/api/http'
import { okResponseSchema, type OkResponse } from '@/api/types'
import {
  regenerateSubNodeNamesResponseSchema,
  subNodeSchema,
  subNodesListResponseSchema,
  type ListSubNodesParams,
  type RegenerateSubNodeNamesInput,
  type RegenerateSubNodeNamesResponse,
  type SubNode,
  type SubNodeSortItem,
  type UpdateSubNodeInput,
} from '@/api/types/subNodes'

export * from '@/api/types/subNodes'

export const subNodeKeys = {
  all: ['sub-nodes'] as const,
  list: (params: ListSubNodesParams = {}) => ['sub-nodes', 'list', params] as const,
  user: (userId: number) => ['users', 'sub-nodes', userId] as const,
}

export function listSubNodes(params: ListSubNodesParams = {}): Promise<SubNode[]> {
  const qs = new URLSearchParams()
  if (params.node_id && params.node_id > 0) qs.set('node_id', String(params.node_id))
  if (params.inbound_id && params.inbound_id > 0) qs.set('inbound_id', String(params.inbound_id))
  if (params.kind) qs.set('kind', params.kind)
  if (params.visible !== undefined) qs.set('visible', String(params.visible))
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return requestJSON(`api/sub-nodes${suffix}`, subNodesListResponseSchema).then((r) => r.sub_nodes)
}

export function updateSubNode(id: number, req: UpdateSubNodeInput): Promise<SubNode> {
  return requestJSON(`api/sub-nodes/${id}`, subNodeSchema, { method: 'PUT', body: req })
}

export function reorderSubNodes(items: SubNodeSortItem[]): Promise<OkResponse> {
  return requestJSON('api/sub-nodes/reorder', okResponseSchema, {
    method: 'PUT',
    body: { items },
  })
}

export function batchSetSubNodesVisible(ids: number[], visible: boolean): Promise<OkResponse> {
  return requestJSON('api/sub-nodes/batch-visible', okResponseSchema, {
    method: 'PUT',
    body: { ids, visible },
  })
}

export function listUserSubNodes(userId: number): Promise<SubNode[]> {
  return requestJSON(`api/users/${userId}/sub-nodes`, subNodesListResponseSchema).then(
    (r) => r.sub_nodes,
  )
}

export function regenerateSubNodeNames(
  req: RegenerateSubNodeNamesInput,
): Promise<RegenerateSubNodeNamesResponse> {
  return requestJSON('api/sub-nodes/regenerate-names', regenerateSubNodeNamesResponseSchema, {
    method: 'POST',
    body: req,
  })
}

export function useSubNodes(
  params: ListSubNodesParams = {},
  options?: { enabled?: boolean },
) {
  return useQuery({
    queryKey: subNodeKeys.list(params),
    queryFn: () => listSubNodes(params),
    enabled: options?.enabled ?? true,
  })
}

export function useUserSubNodes(userId: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: subNodeKeys.user(userId),
    queryFn: () => listUserSubNodes(userId),
    enabled: userId > 0 && (options?.enabled ?? true),
  })
}

export function useUpdateSubNode() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, ...req }: UpdateSubNodeInput & { id: number }) => updateSubNode(id, req),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: subNodeKeys.all })
    },
  })
}

export function useReorderSubNodes() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (items: SubNodeSortItem[]) => reorderSubNodes(items),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: subNodeKeys.all })
      void qc.invalidateQueries({ queryKey: ['plans'] })
    },
  })
}

export function useBatchSubNodesVisible() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ ids, visible }: { ids: number[]; visible: boolean }) =>
      batchSetSubNodesVisible(ids, visible),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: subNodeKeys.all })
    },
  })
}

export function useRegenerateSubNodeNames() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: RegenerateSubNodeNamesInput) => regenerateSubNodeNames(req),
    onSuccess: (_data, vars) => {
      if (!vars.dry_run) {
        void qc.invalidateQueries({ queryKey: subNodeKeys.all })
        void qc.invalidateQueries({ queryKey: ['inbounds'] })
        void qc.invalidateQueries({ queryKey: ['plans'] })
      }
    },
  })
}
