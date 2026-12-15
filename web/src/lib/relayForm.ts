import {
  reconcileForwardIPsOnNodeChange,
  type NodeAddrContext,
} from './forwardIp.ts'

export type RelayNetworkValue = 'tcp' | 'tcp_udp' | 'tcp+udp' | 'udp'

export interface RelayCreatePayloadItem {
  node_id: number
  port?: number
  public_port?: number
  listen?: string
  send_through?: string
  relay_target_host?: string
  name?: string
  network?: RelayNetworkValue
  health_check?: boolean
  conn_log?: boolean
  enabled?: boolean
  remark?: string
}

export interface StandaloneRelayPayloadInput {
  nodeId: number
  port: number
  publicPort: number
  name: string
  listen: string
  sendThrough: string
  network: RelayNetworkValue
  enabled: boolean
  healthCheck: boolean
  connLog: boolean
  remark: string
  relayTargetHost?: string
}

export interface NodeRelayOverride {
  listen: string
  sendThrough: string
  publicPort: string
}

export interface MultiNodeRelayPayloadNodeInput {
  nodeId: number
  port: number
  publicPort: number
  listen: string
  sendThrough: string
}

export interface MultiNodeRelayPayloadSharedInput {
  network: RelayNetworkValue
  enabled: boolean
  healthCheck: boolean
  connLog: boolean
  remark: string
}

export function buildStandaloneRelayItem(
  input: StandaloneRelayPayloadInput,
): RelayCreatePayloadItem {
  const name = input.name.trim()
  const listen = input.listen.trim() || '::'
  const sendThrough = input.sendThrough.trim()
  const remark = input.remark.trim()
  const relayTargetHost = (input.relayTargetHost ?? '').trim()

  const item: RelayCreatePayloadItem = {
    node_id: input.nodeId,
    port: input.port,
    listen,
    network: input.network,
    enabled: input.enabled,
    health_check: input.healthCheck,
    conn_log: input.connLog,
  }
  if (name) item.name = name
  if (sendThrough) item.send_through = sendThrough
  if (input.publicPort > 0) item.public_port = input.publicPort
  if (relayTargetHost) item.relay_target_host = relayTargetHost
  if (remark) item.remark = remark
  return item
}

export function buildMultiNodeRelayItems(
  nodes: readonly MultiNodeRelayPayloadNodeInput[],
  shared: MultiNodeRelayPayloadSharedInput,
): RelayCreatePayloadItem[] {
  const remark = shared.remark.trim()
  return nodes.map((n) => {
    const listen = n.listen.trim() || '::'
    const sendThrough = n.sendThrough.trim()
    const item: RelayCreatePayloadItem = {
      node_id: n.nodeId,
      port: n.port,
      listen,
      network: shared.network,
      enabled: shared.enabled,
      health_check: shared.healthCheck,
      conn_log: shared.connLog,
    }
    if (sendThrough) item.send_through = sendThrough
    if (n.publicPort > 0) item.public_port = n.publicPort
    if (remark) item.remark = remark
    return item
  })
}

export function reconcileAddRelayIPsOnNodeSwitch(
  prevListen: string,
  prevSendThrough: string,
  nextNode?: NodeAddrContext | null,
): { listen: string; sendThrough: string } {
  return reconcileForwardIPsOnNodeChange(prevListen, prevSendThrough, nextNode)
}
