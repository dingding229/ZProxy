import { z } from 'zod'
import { PROTOCOL_IDS, type ProtocolId } from '@/lib/protocols'

// ==================== 协议 Schema（元数据单一来源见 lib/protocols.ts） ====================

export const protocolSchema = z.enum(PROTOCOL_IDS)
export type { ProtocolId }

// ==================== 通用响应 ====================

export const okResponseSchema = z.object({
  ok: z.boolean(),
})
export type OkResponse = z.infer<typeof okResponseSchema>

// ==================== Users（internal/master/server/users.go） ====================

export const userOnlineNodeSchema = z.object({
  node_id: z.number().int(),
  conns: z.number().int(),
  ips: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
})
export type UserOnlineNode = z.infer<typeof userOnlineNodeSchema>

export const userListItemSchema = z.object({
  id: z.number().int(),
  name: z.string(),
  enabled: z.boolean(),
  note: z.string(),
  created_at: z.number().int(),
  updated_at: z.number().int(),
  last_active_at: z.number().int().default(0),
  online: z.boolean().default(false),
  online_conns: z.number().int().default(0),
  today_up: z.number().int(),
  today_down: z.number().int(),
  month_up: z.number().int(),
  month_down: z.number().int(),
})
export type UserListItem = z.infer<typeof userListItemSchema>

export const userListResponseSchema = z.object({
  users: z.array(userListItemSchema),
})
export type UserListResponse = z.infer<typeof userListResponseSchema>

export const userDetailSchema = z.object({
  id: z.number().int(),
  name: z.string(),
  enabled: z.boolean(),
  sub_token: z.string(),
  uuid: z.string(),
  ss_key: z.string(),
  anytls_pass: z.string(),
  socks_user: z.string(),
  socks_pass: z.string(),
  snell_psk: z.string(),
  note: z.string(),
  created_at: z.number().int(),
  updated_at: z.number().int(),
  last_active_at: z.number().int().default(0),
  online: z.boolean().default(false),
  online_conns: z.number().int().default(0),
  online_nodes: z
    .array(userOnlineNodeSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type UserDetail = z.infer<typeof userDetailSchema>

export const createUserRequestSchema = z.object({
  name: z.string().trim().min(1, '请输入用户名'),
  note: z.string().trim().optional(),
})
export type CreateUserRequest = z.infer<typeof createUserRequestSchema>

export const updateUserRequestSchema = z.object({
  name: z.string().trim().min(1, '用户名不能为空').optional(),
  note: z.string().trim().optional(),
  enabled: z.boolean().optional(),
})
export type UpdateUserRequest = z.infer<typeof updateUserRequestSchema>

// ==================== Inbounds（internal/master/server/inbounds.go & wire.go） ====================

export const socks5SettingsSchema = z.object({
  udp: z.boolean(),
})
export type Socks5Settings = z.infer<typeof socks5SettingsSchema>

export const ss2022MethodSchema = z.enum([
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
])
export type SS2022Method = z.infer<typeof ss2022MethodSchema>

export const ss2022SettingsSchema = z.object({
  method: ss2022MethodSchema,
  server_key: z.string().optional(),
  udp: z.boolean(),
  port_range_start: z.number().int().optional(),
  port_range_end: z.number().int().optional(),
})
export type SS2022Settings = z.infer<typeof ss2022SettingsSchema>

export const shadowsocksMethodSchema = z.enum([
  'aes-128-gcm',
  'aes-256-gcm',
  'chacha20-ietf-poly1305',
])
export type ShadowsocksMethod = z.infer<typeof shadowsocksMethodSchema>

export const shadowsocksSettingsSchema = z.object({
  method: shadowsocksMethodSchema,
  udp: z.boolean(),
})
export type ShadowsocksSettings = z.infer<typeof shadowsocksSettingsSchema>

export const realitySettingsSchema = z.object({
  dest: z.string().min(1),
  server_names: z.array(z.string()).min(1),
  private_key: z.string().optional(),
  short_ids: z.array(z.string()),
})
export type RealitySettings = z.infer<typeof realitySettingsSchema>

export const transportSettingsSchema = z.object({
  type: z.enum(['tcp', 'ws', 'grpc', 'xhttp']),
  path: z.string().optional(),
  host: z.string().optional(),
  service_name: z.string().optional(),
  mode: z.string().optional(),
  extra: z.record(z.string(), z.unknown()).optional(),
})
export type TransportSettings = z.infer<typeof transportSettingsSchema>

export const securitySettingsSchema = z.object({
  type: z.enum(['none', 'tls', 'reality']),
  cert_pem: z.string().optional(),
  key_pem: z.string().optional(),
  alpn: z.array(z.string()).optional(),
  reality: realitySettingsSchema.optional(),
})
export type SecuritySettings = z.infer<typeof securitySettingsSchema>

export const vlessSettingsSchema = z.object({
  flow: z.string(),
  decryption: z.string(),
  udp: z.boolean(),
  transport: transportSettingsSchema,
  security: securitySettingsSchema,
})
export type VLESSSettings = z.infer<typeof vlessSettingsSchema>

export const trojanSettingsSchema = z.object({
  udp: z.boolean(),
  transport: transportSettingsSchema,
  security: securitySettingsSchema,
})
export type TrojanSettings = z.infer<typeof trojanSettingsSchema>

export const vmessSettingsSchema = z.object({
  udp: z.boolean(),
  transport: transportSettingsSchema,
  security: securitySettingsSchema,
})
export type VMessSettings = z.infer<typeof vmessSettingsSchema>

export const hysteria2SettingsSchema = z.object({
  cert_pem: z.string(),
  key_pem: z.string().optional(),
  obfs_password: z.string().optional(),
  up_mbps: z.number().int().optional(),
  down_mbps: z.number().int().optional(),
  ignore_client_bandwidth: z.boolean().optional(),
  udp: z.boolean(),
  port_hop_start: z.number().int().optional(),
  port_hop_end: z.number().int().optional(),
})
export type Hysteria2Settings = z.infer<typeof hysteria2SettingsSchema>

export const vlessRealitySettingsSchema = z.object({
  flow: z.string(),
  dest: z.string().min(1),
  server_names: z.array(z.string()).min(1),
  private_key: z.string().optional(), // 列表接口脱敏不返回私钥，详情接口返回
  short_ids: z.array(z.string()),
  udp: z.boolean(),
})
export type VLESSRealitySettings = z.infer<typeof vlessRealitySettingsSchema>

export const anytlsSettingsSchema = z.object({
  security: z.enum(['tls', 'reality']).optional(),
  cert_pem: z.string().optional(),
  key_pem: z.string().optional(),
  reality: realitySettingsSchema.optional(),
  padding_scheme: z.array(z.string()).optional(),
})
export type AnyTLSSettings = z.infer<typeof anytlsSettingsSchema>

export const certInfoSchema = z.object({
  subject_cn: z.string(),
  sans: z.array(z.string()).nullable().transform((v) => v ?? []),
  not_after: z.number().int(),
})
export type CertInfo = z.infer<typeof certInfoSchema>

export const snellModeSchema = z.enum(['default', 'unshaped', 'unsafe-raw'])
export type SnellMode = z.infer<typeof snellModeSchema>

export const snellSettingsSchema = z.object({
  version: z.number().int(),
  obfs: z.enum(['off', 'http', 'tls']),
  ipv6: z.boolean(),
  mode: snellModeSchema.optional(),
  port_range_start: z.number().int(),
  port_range_end: z.number().int(),
})
export type SnellSettings = z.infer<typeof snellSettingsSchema>

export const inboundUserPortSchema = z.object({
  user_id: z.number().int(),
  user_name: z.string(),
  port: z.number().int(),
})
export type InboundUserPort = z.infer<typeof inboundUserPortSchema>

export const inboundSettingsSchema = z.union([
  socks5SettingsSchema,
  ss2022SettingsSchema,
  shadowsocksSettingsSchema,
  vlessSettingsSchema,
  trojanSettingsSchema,
  vmessSettingsSchema,
  hysteria2SettingsSchema,
  vlessRealitySettingsSchema,
  anytlsSettingsSchema,
  snellSettingsSchema,
  z.record(z.string(), z.unknown()),
])
export type InboundSettings = z.infer<typeof inboundSettingsSchema>

export const inboundSchema = z.object({
  id: z.number().int(),
  node_id: z.number().int(),
  node_name: z.string().optional(),
  tag: z.string(),
  protocol: z.string(),
  listen: z.string(),
  port: z.number().int(),
  settings: z.record(z.string(), z.unknown()),
  public_key: z.string().optional(),
  cert_info: certInfoSchema.nullable().optional(),
  user_ports: z.array(inboundUserPortSchema).nullable().optional(),
  access_log: z.boolean(),
  all_users: z.boolean(),
  user_ids: z.array(z.number().int()),
  enabled: z.boolean(),
  sort: z.number().int(),
  created_at: z.number().int(),
  updated_at: z.number().int(),
})
export type Inbound = z.infer<typeof inboundSchema>

export const nodeInboundsResponseSchema = z.object({
  inbounds: z.array(inboundSchema),
})
export type NodeInboundsResponse = z.infer<typeof nodeInboundsResponseSchema>

export const createInboundRequestSchema = z.object({
  tag: z.string().regex(/^[a-z0-9-]{1,32}$/, '标签仅支持小写字母、数字和短横线（1-32 位）'),
  protocol: protocolSchema,
  listen: z.string().optional(),
  port: z.number().int().min(0).max(65535),
  settings: z.record(z.string(), z.unknown()),
  access_log: z.boolean().optional(),
  all_users: z.boolean().optional(),
  user_ids: z.array(z.number().int()).optional(),
  enabled: z.boolean().optional(),
  sort: z.number().int().optional(),
})
export type CreateInboundRequest = z.infer<typeof createInboundRequestSchema>

export const updateInboundRequestSchema = z.object({
  tag: z.string().regex(/^[a-z0-9-]{1,32}$/).optional(),
  protocol: protocolSchema.optional(),
  listen: z.string().optional(),
  port: z.number().int().min(0).max(65535).optional(),
  settings: z.record(z.string(), z.unknown()).optional(),
  access_log: z.boolean().optional(),
  all_users: z.boolean().optional(),
  user_ids: z.array(z.number().int()).optional(),
  enabled: z.boolean().optional(),
  sort: z.number().int().optional(),
})
export type UpdateInboundRequest = z.infer<typeof updateInboundRequestSchema>

export const realityKeypairResponseSchema = z.object({
  private_key: z.string(),
  public_key: z.string(),
})
export type RealityKeypairResponse = z.infer<typeof realityKeypairResponseSchema>

export const anytlsSelfSignedResponseSchema = z.object({
  cert_pem: z.string(),
  key_pem: z.string(),
  cert_info: certInfoSchema.nullable().optional(),
})
export type AnyTLSSelfSignedResponse = z.infer<typeof anytlsSelfSignedResponseSchema>

// ==================== Stats（internal/master/server/stats.go & store/traffic.go） ====================

export const trafficPairSchema = z.object({
  up: z.number().int(),
  down: z.number().int(),
})
export type TrafficPair = z.infer<typeof trafficPairSchema>

export const nodeTrafficSummarySchema = z.object({
  node_id: z.number().int(),
  node_name: z.string(),
  up: z.number().int(),
  down: z.number().int(),
})
export type NodeTrafficSummary = z.infer<typeof nodeTrafficSummarySchema>

export const overviewUserTrafficSchema = z.object({
  user_id: z.number().int(),
  name: z.string(),
  today_up: z.number().int(),
  today_down: z.number().int(),
  month_up: z.number().int(),
  month_down: z.number().int(),
})
export type OverviewUserTraffic = z.infer<typeof overviewUserTrafficSchema>

export const statsOverviewResponseSchema = z.object({
  today: trafficPairSchema,
  month: trafficPairSchema,
  nodes: z.array(nodeTrafficSummarySchema),
  users: z.array(overviewUserTrafficSchema),
  online_users: z.number().int(),
})
export type StatsOverviewResponse = z.infer<typeof statsOverviewResponseSchema>

export const trafficGranularitySchema = z.enum(['hour', 'day'])
export type TrafficGranularity = z.infer<typeof trafficGranularitySchema>

export const trafficPointSchema = z.object({
  time: z.number().int(),
  up: z.number().int(),
  down: z.number().int(),
})
export type TrafficPoint = z.infer<typeof trafficPointSchema>

export const statsTrafficResponseSchema = z.object({
  granularity: trafficGranularitySchema,
  from: z.number().int(),
  to: z.number().int(),
  points: z.array(trafficPointSchema).nullable().transform((v) => v ?? []),
})
export type StatsTrafficResponse = z.infer<typeof statsTrafficResponseSchema>

export const trafficGroupBySchema = z.enum(['user', 'node', 'inbound'])
export type TrafficGroupBy = z.infer<typeof trafficGroupBySchema>

export const groupTrafficPointSchema = z.object({
  t: z.number().int(),
  up: z.number().int(),
  down: z.number().int(),
})
export type GroupTrafficPoint = z.infer<typeof groupTrafficPointSchema>

export const groupedTrafficSeriesSchema = z.object({
  key: z.string(),
  label: z.string(),
  points: z.array(groupTrafficPointSchema).nullable().transform((v) => v ?? []),
})
export type GroupedTrafficSeries = z.infer<typeof groupedTrafficSeriesSchema>

export const statsTrafficGroupedResponseSchema = z.object({
  granularity: trafficGranularitySchema,
  from: z.number().int(),
  to: z.number().int(),
  group_by: trafficGroupBySchema,
  series: z.array(groupedTrafficSeriesSchema).nullable().transform((v) => v ?? []),
})
export type StatsTrafficGroupedResponse = z.infer<typeof statsTrafficGroupedResponseSchema>

export interface StatsTrafficParams {
  user_id?: number
  node_id?: number
  inbound_id?: number
  from?: number
  to?: number
  granularity?: TrafficGranularity
}

export interface StatsTrafficGroupedParams extends StatsTrafficParams {
  group_by: TrafficGroupBy
}

// ==================== Node Metrics & Resync（internal/master/server/nodes.go & hub.go） ====================

export const nodeMetricPointSchema = z.object({
  t: z.number().int(),
  cpu_pct: z.number(),
  mem_used: z.number().int(),
  net_rx_bps: z.number().int(),
  net_tx_bps: z.number().int(),
  proxy_conns: z.number().int(),
})
export type NodeMetricPoint = z.infer<typeof nodeMetricPointSchema>

export const nodeMetricsResponseSchema = z.object({
  node_id: z.number().int(),
  minutes: z.number().int(),
  points: z.array(nodeMetricPointSchema).nullable().transform((v) => v ?? []),
})
export type NodeMetricsResponse = z.infer<typeof nodeMetricsResponseSchema>

export const resyncNodeResponseSchema = z.object({
  ok: z.boolean(),
  revision: z.number().int(),
})
export type ResyncNodeResponse = z.infer<typeof resyncNodeResponseSchema>

// ==================== Conns（internal/master/server/stats.go & wire.go） ====================

export const connInfoSchema = z.object({
  id: z.string(),
  user_id: z.number().int(),
  inbound_tag: z.string(),
  network: z.string(), // "tcp" | "udp"
  source: z.string(),
  destination: z.string(),
  start: z.number().int(),
  up: z.number().int(),
  down: z.number().int(),
})
export type ConnInfo = z.infer<typeof connInfoSchema>

export const aggregatedConnSchema = connInfoSchema.extend({
  node_id: z.number().int(),
})
export type AggregatedConn = z.infer<typeof aggregatedConnSchema>

export const allConnsResponseSchema = z.object({
  conns: z.array(aggregatedConnSchema).nullable().transform((v) => v ?? []),
  partial_nodes: z.array(z.number().int()).nullable().transform((v) => v ?? []),
})
export type AllConnsResponse = z.infer<typeof allConnsResponseSchema>

export const nodeConnsResponseSchema = z.object({
  conns: z.array(connInfoSchema).nullable().transform((v) => v ?? []),
})
export type NodeConnsResponse = z.infer<typeof nodeConnsResponseSchema>

export const killConnsRequestSchema = z
  .object({
    ids: z.array(z.string()).optional(),
    user_id: z.number().int().positive().optional(),
  })
  .refine((v) => (v.ids && v.ids.length > 0) || (v.user_id !== undefined && v.user_id > 0), {
    message: '必须提供 ids 或 user_id',
  })
export type KillConnsRequest = z.infer<typeof killConnsRequestSchema>
