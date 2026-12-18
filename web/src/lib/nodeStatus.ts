import type { NodeItem } from '@/api/nodes'

export type NodeConnectionState = 'online' | 'pending' | 'offline'

/**
 * 判断节点是否从未接入过（未在线且从未上报过心跳）。
 */
export function isNodeNeverConnected(
  node: Pick<NodeItem, 'online' | 'last_seen_at'>,
): boolean {
  return !node.online && (!node.last_seen_at || node.last_seen_at <= 0)
}

/**
 * 统一计算节点连接三态：online（在线）、pending（等待接入，从未连接）、offline（曾在线但已离线）。
 */
export function getNodeConnectionState(
  node: Pick<NodeItem, 'online' | 'last_seen_at'>,
): NodeConnectionState {
  if (node.online) return 'online'
  if (!node.last_seen_at || node.last_seen_at <= 0) return 'pending'
  return 'offline'
}

export interface NodeStateCounts {
  total: number
  online: number
  offline: number
  pending: number
}

/**
 * 统计节点三态数量：将「等待接入」与「离线」分开统计。
 */
export function summarizeNodeStates(
  nodes: ReadonlyArray<Pick<NodeItem, 'online' | 'last_seen_at'>>,
): NodeStateCounts {
  let online = 0
  let offline = 0
  let pending = 0
  for (const n of nodes) {
    const st = getNodeConnectionState(n)
    if (st === 'online') online += 1
    else if (st === 'pending') pending += 1
    else offline += 1
  }
  return { total: nodes.length, online, offline, pending }
}

export interface AccessControlDisplay {
  label: string
  muted: boolean
  hint?: string
}

/**
 * 计算节点详情「访问控制模式」展示文案（前端判断）：
 * - 在线且 revision === 0（尚无任何配置/入站）：显示「待命（尚无入站）」，不误报「未知 / 节点离线」。
 * - 从未接入节点：显示「等待接入」。
 */
export function getNodeAccessControlDisplay(
  node: Pick<
    NodeItem,
    | 'online'
    | 'last_seen_at'
    | 'revision'
    | 'access_control_applied_mode'
    | 'access_control_effective_mode'
    | 'access_control_desired_mode'
    | 'access_control_applied_rev'
  >,
): AccessControlDisplay {
  const applied =
    node.access_control_applied_mode ?? node.access_control_effective_mode ?? 'unknown'
  const desiredLabel =
    node.access_control_desired_mode === 'remote_dns_compat' ? '远端 DNS 兼容' : '严格模式'

  if (applied === 'unknown') {
    if (node.online && (node.revision ?? 0) === 0) {
      return {
        label: '待命（尚无入站）',
        muted: true,
        hint: `期望：${desiredLabel}（添加入站并下发配置后生效）`,
      }
    }
    if (isNodeNeverConnected(node)) {
      return {
        label: '等待接入',
        muted: true,
        hint: `期望：${desiredLabel}（尚未安装 Agent）`,
      }
    }
    return {
      label: '未知',
      muted: true,
      hint: `期望：${desiredLabel}（服务器离线或未下发最新配置）`,
    }
  }
  if (applied === 'remote_dns_compat') {
    return {
      label: '远端 DNS 兼容',
      muted: false,
      hint: node.access_control_applied_rev
        ? `已下发 rev ${node.access_control_applied_rev}`
        : undefined,
    }
  }
  return {
    label: '严格模式',
    muted: false,
    hint: node.access_control_applied_rev
      ? `已下发 rev ${node.access_control_applied_rev}`
      : undefined,
  }
}

export const RAW_SESSION_HINT = '按在线服务器最近一次心跳汇总原始会话。中转和落地分别计数，未合并；与实时查询的采样时间可能不同。'

export function rawSessionCount(nodes: Pick<NodeItem, 'online' | 'status'>[]) {
  return nodes.reduce((sum, n) => sum + (n.online ? n.status?.proxy_conns ?? 0 : 0), 0)
}
