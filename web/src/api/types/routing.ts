import { ApiError } from '../http'

// ---------- Outbounds ----------

export type OutboundType = 'direct' | 'socks5' | 'http' | 'node' | 'wireguard'

export interface OutboundSettings {
  // direct / socks5 / http
  send_through?: string
  send_through_v4?: string
  send_through_v6?: string
  domain_strategy?: string
  // socks5 / http
  server?: string
  port?: number
  username?: string
  password?: string
  has_password?: boolean
  udp?: boolean
  tls?: boolean
  server_name?: string
  // wireguard / warp
  mode?: string // 'warp_auto'
  secret_key?: string
  has_secret_key?: boolean
  pre_shared_key?: string
  has_pre_shared_key?: boolean
  peer_public_key?: string
  endpoint?: string
  address?: string[]
  reserved?: number[]
  mtu?: number
  keepalive_sec?: number
}

export interface OutboundEgressDelivery {
  status: 'applied' | 'degraded' | 'stripped'
  detail?: string
}

export interface OutboundItem {
  id: number
  tag: string
  name: string
  type: OutboundType
  node_id: number | null
  target_inbound_id?: number | null
  via_user_id?: number | null
  settings: OutboundSettings
  needs_reentry: boolean
  egress_delivery?: OutboundEgressDelivery
  created_at: number
  updated_at: number
}

export interface OutboundNodeStatus {
  node_id: number
  node_name: string
  online: boolean
  bound: boolean
  available: boolean
  warp_status?: 'pending' | 'ready' | 'failed' | string
  warp_error?: string
  health_ok?: boolean | null
  latency_ms?: number
  health_error?: string
  checked_at?: number
}

export interface OutboundNodesResponse {
  outbound_id: number
  tag: string
  type: OutboundType
  node_id: number | null
  nodes: OutboundNodeStatus[]
}

export interface OutboundTestResult {
  tag: string
  ok: boolean
  status?: number
  latency_ms?: number
  exit_ip?: string
  exit_loc?: string
  error?: string
}

export interface OutboundRef {
  route_set_id: number
  route_set_name: string
  rule_id?: number
  remark?: string
}

export class OutboundInUseError extends ApiError {
  references: OutboundRef[]

  constructor(message: string, references: OutboundRef[]) {
    super(409, 'outbound_in_use', message)
    this.name = 'OutboundInUseError'
    this.references = references
  }
}

export class RouteSetInUseError extends ApiError {
  nodeIDs: number[]

  constructor(message: string, nodeIDs: number[]) {
    super(409, 'route_set_in_use', message)
    this.name = 'RouteSetInUseError'
    this.nodeIDs = nodeIDs
  }
}

// ---------- Route Sets ----------

export interface SniffingSpec {
  enabled: boolean
  override?: boolean
  timeout_ms?: number
}

export interface RuleConditions {
  inbound_tags?: string[]
  user_ids?: number[]
  network?: string
  ports?: string
  protocols?: string[]
  domain_full?: string[]
  domain_suffix?: string[]
  domain_keyword?: string[]
  domain_regexp?: string[]
  geosite?: string[]
  ip_cidr?: string[]
  geoip?: string[]
}

export interface RouteRuleItem {
  id: number
  position: number
  enabled: boolean
  outbound: string
  conditions: RuleConditions
  remark: string
  hit_count: number
  last_hit_at: number
}

export interface RouteSetWarning {
  node_id: number
  rule_id: number
  reason: string
}

export interface RouteSetItem {
  id: number
  name: string
  default_outbound: string
  domain_strategy: string
  sniffing: SniffingSpec
  rules: RouteRuleItem[]
  warnings?: RouteSetWarning[]
  created_at: number
  updated_at: number
}

export interface RouteRuleDraft {
  id?: number
  enabled: boolean
  outbound: string
  conditions: RuleConditions
  remark: string
}

export type RouteTemplateName = 'block_private' | 'block_bt' | 'block_cn' | 'streaming_warp'

// ---------- GeoData ----------

export interface GeoDataRecord {
  kind: 'geosite' | 'geoip' | string
  sha256: string
  size: number
  source_url: string
  fetched_at: number
}

export interface GeoDataSettings {
  geosite_source: string
  geoip_source: string
  auto_update: boolean
  allow_private_ip?: boolean
  warp_api_version: string
}

export interface GeoDataResponse {
  files: GeoDataRecord[]
  settings: GeoDataSettings
}

// ---------- Error Formatter ----------

export function formatRoutingError(err: unknown): string {
  if (err instanceof OutboundInUseError) {
    return `该出站正被 ${err.references.length} 处路由规则引用，无法删除`
  }
  if (err instanceof RouteSetInUseError) {
    return `该路由方案正被 ${err.nodeIDs.length} 台服务器使用，请先解绑后再删除`
  }
  if (err instanceof ApiError) {
    switch (err.code) {
      case 'outbound_in_use':
        return '该出站正被路由规则引用，无法删除'
      case 'route_set_in_use':
        return '该路由方案正被服务器使用，请先在服务器详情解绑'
      case 'outbound_loop':
        return `检测到出站链路成环：${err.message}`
      case 'node_offline':
        return '目标服务器当前离线，无法执行操作'
      case 'warp_register_failed':
        return `WARP 自动注册失败：${err.message}`
      case 'geodata_update_failed':
        return `GeoData 更新失败：${err.message}`
      case 'timeout':
        return '出站测试超时，请检查出站配置或目标网络'
      case 'conflict':
        return `名称冲突：${err.message}`
      default:
        return err.message || `请求失败（HTTP ${err.status}）`
    }
  }
  return err instanceof Error ? err.message : '操作失败，请稍后重试'
}

export function isAutoWarpOutbound(o: Pick<OutboundItem, 'type' | 'node_id' | 'settings'>): boolean {
  return o.type === 'wireguard' && o.node_id == null
}
