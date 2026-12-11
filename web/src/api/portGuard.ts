import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { request, requestJSON } from './http'
import { nodeKeys } from './nodes'

export const portGuardPortSchema = z.object({
  proto: z.enum(['tcp', 'udp']).catch('tcp'),
  port: z.number().int(),
  end: z.number().int().optional().default(0),
  cidrs: z.array(z.string()).nullish().transform((v) => v ?? []),
})

export type PortGuardPort = z.output<typeof portGuardPortSchema>

export const portGuardAllowedSchema = z.object({
  proto: z.string().default('tcp'),
  port: z.number().int(),
  end: z.number().int().optional().default(0),
  source: z.string().default('custom'), // zproxy | ssh | custom
  label: z.string().optional().default(''),
})

export type PortGuardAllowed = z.output<typeof portGuardAllowedSchema>

export const portGuardDropSchema = z.object({
  proto: z.string().default('tcp'),
  port: z.number().int(),
  ip: z.string(),
  count: z.number().default(0),
  last_at: z.number().default(0),
  country: z.string().optional().default(''),
  asn: z.union([z.string(), z.number()]).optional().transform((v) => (v == null ? '' : String(v))),
})

export type PortGuardDrop = z.output<typeof portGuardDropSchema>

export const portGuardConfigSchema = z.object({
  enabled: z.boolean().default(false),
  ports: z.array(portGuardPortSchema).nullish().transform((v) => v ?? []),
  ssh_ports: z.array(z.number().int()).nullish().transform((v) => v ?? []),
})

export type PortGuardConfig = z.output<typeof portGuardConfigSchema>

export const portGuardStatusSchema = z.object({
  state: z.string().default('off'), // off | pending | active | reverted | off_local | error
  reason: z.string().optional().default(''),
  active_revision: z.number().default(0),
  effective: z.boolean().optional(),
  deadline_in: z.number().optional(),
  deadline_at: z.number().optional().default(0),
  ssh_ports: z.array(z.number().int()).nullish().transform((v) => v ?? []),
  allowed: z.array(portGuardAllowedSchema).nullish().transform((v) => v ?? []),
  reported_at: z.number().optional().default(0),
})

export type PortGuardStatus = z.output<typeof portGuardStatusSchema>

export const portGuardResponseSchema = z.object({
  supported: z.boolean().default(false),
  online: z.boolean().default(false),
  config: portGuardConfigSchema.nullish().transform((v) => v ?? { enabled: false, ports: [], ssh_ports: [] }),
  revision: z.number().default(0),
  status: portGuardStatusSchema
    .nullish()
    .transform((v) => v ?? { state: 'off', reason: '', active_revision: 0, deadline_at: 0, ssh_ports: [], allowed: [], reported_at: 0 }),
  drops: z.array(portGuardDropSchema).nullish().transform((v) => v ?? []),
})

export type PortGuardResponse = z.output<typeof portGuardResponseSchema>

export const portGuardListenerSchema = z.object({
  proto: z.string().default('tcp'),
  port: z.number().int(),
  process: z.string().optional().default(''),
  kind: z.string().default('other'), // zproxy | ssh | master | docker | other
  uncontrolled: z.boolean().optional().default(false),
})

export type PortGuardListener = z.output<typeof portGuardListenerSchema>

export const portGuardScanResponseSchema = z.object({
  available: z.boolean().default(false),
  reason: z.string().optional().default(''),
  ssh_ports: z.array(z.number().int()).nullish().transform((v) => v ?? []),
  listeners: z.array(portGuardListenerSchema).nullish().transform((v) => v ?? []),
  error: z.string().optional().default(''),
})

export type PortGuardScanResponse = z.output<typeof portGuardScanResponseSchema>

export interface UpdatePortGuardPayload {
  enabled: boolean
  ports: Array<{ proto: 'tcp' | 'udp'; port: number; end?: number; cidrs?: string[] }>
  ssh_ports: number[]
}

export const portGuardKeys = {
  detail: (nodeId: number) => ['nodes', nodeId, 'port-guard'] as const,
}

export function formatPortGuardStateLabel(state?: string | null): {
  label: string
  variant: 'default' | 'success' | 'warning' | 'destructive' | 'info'
} {
  switch (state) {
    case 'active':
      return { label: '防护中', variant: 'success' }
    case 'pending':
      return { label: '待确认', variant: 'warning' }
    case 'reverted':
      return { label: '已自动恢复', variant: 'warning' }
    case 'off_local':
      return { label: '本机已关闭', variant: 'default' }
    case 'error':
      return { label: '异常放行', variant: 'destructive' }
    default:
      return { label: '未开启', variant: 'default' }
  }
}

export function formatPortGuardReason(reason?: string | null): string {
  switch (reason) {
    case 'no_nft':
      return '节点未安装 nftables，无法启用端口防护'
    case 'no_permission':
      return 'Agent 缺少网络防火墙权限（需要 CAP_NET_ADMIN / root）'
    case 'no_conntrack':
      return '内核缺少 conntrack 连接跟踪支持，已自动放行避免断连'
    case 'ssh_unknown':
      return '未能自动识别到 SSH 端口，需手动填写 SSH 端口并确认后才能开启'
    case 'pending':
      return '当前有待确认的变更，请先确认或恢复后再修改'
    default:
      return reason || ''
  }
}

/**
 * 优先按后端返回的相对剩余秒数 deadline_in + 单调时钟（performance.now）倒计时，
 * 避免浏览器本地时钟偏差导致直接判超时；仅当无 deadline_in 时回退到 deadline_at。
 */
export function usePortGuardCountdown({
  active,
  deadlineIn,
  deadlineAt,
  anchorKey,
}: {
  active: boolean
  deadlineIn?: number
  deadlineAt?: number
  anchorKey: number
}): { remainingSec: number; hasDeadline: boolean } {
  const anchorRef = useRef<{ monoMs: number; sec: number } | null>(null)
  const [remainingSec, setRemainingSec] = useState(0)

  const hasDeadlineIn = typeof deadlineIn === 'number' && Number.isFinite(deadlineIn) && deadlineIn >= 0
  const hasDeadlineAt = typeof deadlineAt === 'number' && Number.isFinite(deadlineAt) && deadlineAt > 0
  const hasDeadline = hasDeadlineIn || hasDeadlineAt

  useEffect(() => {
    if (!active || !hasDeadline) {
      anchorRef.current = null
      setRemainingSec(0)
      return
    }
    if (hasDeadlineIn) {
      anchorRef.current = { monoMs: performance.now(), sec: deadlineIn }
      setRemainingSec(Math.max(0, Math.ceil(deadlineIn)))
    } else if (hasDeadlineAt) {
      anchorRef.current = null
      setRemainingSec(Math.max(0, deadlineAt - Math.floor(Date.now() / 1000)))
    }
  }, [active, hasDeadline, hasDeadlineIn, hasDeadlineAt, deadlineIn, deadlineAt, anchorKey])

  useEffect(() => {
    if (!active || !hasDeadline) return
    const timer = window.setInterval(() => {
      if (document.hidden) return
      if (anchorRef.current) {
        const elapsed = (performance.now() - anchorRef.current.monoMs) / 1000
        setRemainingSec(Math.max(0, Math.ceil(anchorRef.current.sec - elapsed)))
      } else if (hasDeadlineAt && deadlineAt) {
        setRemainingSec(Math.max(0, deadlineAt - Math.floor(Date.now() / 1000)))
      }
    }, 500)
    return () => window.clearInterval(timer)
  }, [active, hasDeadline, hasDeadlineAt, deadlineAt])

  return { remainingSec, hasDeadline }
}

export function useNodePortGuard(nodeId: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: portGuardKeys.detail(nodeId),
    queryFn: () => requestJSON(`api/nodes/${nodeId}/port-guard`, portGuardResponseSchema),
    enabled: (options?.enabled ?? true) && nodeId > 0,
    refetchInterval: (q) => (q.state.data?.status.state === 'pending' ? 3000 : false),
    retry: false,
  })
}

export function useScanNodePortGuard(nodeId: number) {
  return useMutation({
    mutationFn: () =>
      requestJSON(`api/nodes/${nodeId}/port-guard/scan`, portGuardScanResponseSchema, {
        method: 'POST',
        body: {},
      }),
  })
}

export function useUpdateNodePortGuard(nodeId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (payload: UpdatePortGuardPayload) =>
      requestJSON(`api/nodes/${nodeId}/port-guard`, portGuardResponseSchema, {
        method: 'PUT',
        body: payload,
      }),
    onSuccess: (updated) => {
      qc.setQueryData(portGuardKeys.detail(nodeId), updated)
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(nodeId) })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
    },
  })
}

export function useConfirmNodePortGuard(nodeId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (revision: number) =>
      request<unknown>(`api/nodes/${nodeId}/port-guard/confirm`, {
        method: 'POST',
        body: { revision },
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: portGuardKeys.detail(nodeId) })
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(nodeId) })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
    },
  })
}

export function useRollbackNodePortGuard(nodeId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (revision: number) =>
      request<unknown>(`api/nodes/${nodeId}/port-guard/rollback`, {
        method: 'POST',
        body: { revision },
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: portGuardKeys.detail(nodeId) })
      void qc.invalidateQueries({ queryKey: nodeKeys.detail(nodeId) })
      void qc.invalidateQueries({ queryKey: nodeKeys.all })
    },
  })
}
