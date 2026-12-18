import { disconnectRows } from '@/lib/connDisplay'
import { toast } from 'sonner'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { requestJSON } from '@/api/http'
import {
  allConnsResponseSchema,
  nodeConnsResponseSchema,
  okResponseSchema,
  type AllConnsResponse,
  type AggregatedConn,
  type KillConnsRequest,
  type NodeConnsResponse,
  type OkResponse,
} from '@/api/types'

export const EMPTY_CONN_DEST_HINT = 'Snell 当前目标按服务器、入站和用户汇总，多条连接共享。旧版 Agent 的 Snell 连接不提供实时目标，可在访问记录查看。'

export interface ListAllConnsParams {
  node_id?: number
  user_id?: number
}

export const connKeys = {
  all: ['conns'] as const,
  listAll: (params: ListAllConnsParams = {}) => ['conns', params] as const,
  byNode: (nodeId: number, userId?: number) =>
    userId && userId > 0
      ? (['conns', 'node', nodeId, 'user', userId] as const)
      : (['conns', 'node', nodeId] as const),
}

// ---------- API Functions ----------

export function listAllConns(
  params: ListAllConnsParams = {},
  signal?: AbortSignal,
): Promise<AllConnsResponse> {
  const qs = new URLSearchParams()
  if (params.node_id && params.node_id > 0) qs.set('node_id', String(params.node_id))
  if (params.user_id && params.user_id > 0) qs.set('user_id', String(params.user_id))
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return requestJSON(`api/conns${suffix}`, allConnsResponseSchema, { signal })
}

export function listNodeConns(
  nodeId: number,
  userId?: number,
  signal?: AbortSignal,
): Promise<NodeConnsResponse> {
  const qs = userId && userId > 0 ? `?user_id=${userId}` : ''
  return requestJSON(`api/nodes/${nodeId}/conns${qs}`, nodeConnsResponseSchema, { signal })
}

export function killNodeConns(nodeId: number, req: KillConnsRequest): Promise<OkResponse> {
  return requestJSON(`api/nodes/${nodeId}/conns/kill`, okResponseSchema, {
    method: 'POST',
    body: req,
  })
}

// ---------- TanStack Query Hooks ----------

export function useAllConns(
  params: ListAllConnsParams = {},
  options?: { enabled?: boolean; refetchInterval?: number | false },
) {
  return useQuery({
    queryKey: connKeys.listAll(params),
    queryFn: ({ signal }) => listAllConns(params, signal),
    enabled: options?.enabled ?? true,
    refetchInterval: options?.refetchInterval ?? 5_000,
    placeholderData: keepPreviousData,
  })
}

export function useNodeConns(
  nodeId: number,
  userId?: number,
  options?: { enabled?: boolean; refetchInterval?: number | false },
) {
  return useQuery({
    queryKey: connKeys.byNode(nodeId, userId),
    queryFn: ({ signal }) => listNodeConns(nodeId, userId, signal),
    enabled: (options?.enabled ?? true) && Number.isInteger(nodeId) && nodeId > 0,
    refetchInterval: options?.refetchInterval ?? 5_000,
    retry: false, // 节点离线返回 409 时不必重复重试
  })
}

export function useKillNodeConns(nodeId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: KillConnsRequest) => killNodeConns(nodeId, req),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: connKeys.all })
      void qc.invalidateQueries({ queryKey: ['users'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useKillConn() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ row, names }: { row: AggregatedConn; names: Map<number, string> }) => killPaths([row], names),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: connKeys.all })
      void qc.invalidateQueries({ queryKey: ['users'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export async function killPaths<T extends AggregatedConn>(rows: T[], names: Map<number, string>) {
  const result = await disconnectRows(rows, (id, ids) => killNodeConns(id, { ids }))
  const { nodes, failed, complete } = result
  const description = nodes.map(id => `${names.get(id) ?? `服务器 #${id}`}：${failed.has(id) ? '发送失败' : '已发送'}`).join('；')
  if (!failed.size) toast.success(`已发送 ${rows.length} 条连接的断开请求`, { description })
  else if (failed.size === nodes.length) toast.error('断开请求全部失败', { description })
  else toast.warning(`部分服务器发送失败，${complete.length}/${rows.length} 条连接已完整下发`, { description })
  return result
}
