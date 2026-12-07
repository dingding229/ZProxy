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

export const userPlanSummarySchema = z.object({
  id: z.number().int(),
  plan_id: z.number().int(),
  plan_name: z.string().default(''),
  used_bytes: z.number().int().default(0),
  quota_bytes: z.number().int().default(0),
  extra_bytes: z.number().int().default(0),
  expires_at: z.number().int().default(0),
  status: z.enum(['active', 'exhausted', 'expired', 'disabled']).default('active'),
  priority: z.number().int().default(0),
  period_start: z.number().int().default(0),
  period_end: z.number().int().default(0),
})
export type UserPlanSummary = z.infer<typeof userPlanSummarySchema>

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
  plans: z
    .array(userPlanSummarySchema)
    .nullish()
    .transform((v) => v ?? []),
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
  sub_short_code: z.string().optional().default(''),
  sub_entries: z.enum(['direct', 'relay', 'both']).optional().default('both'),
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
  plans: z
    .array(userPlanSummarySchema)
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
  sub_entries: z.enum(['direct', 'relay', 'both']).optional(),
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

export const inboundRelayBriefSchema = z.object({
  forward_id: z.number().int(),
  node_id: z.number().int(),
  node_name: z.string(),
  port: z.number().int(),
  status: z.string(),
})
export type InboundRelayBrief = z.infer<typeof inboundRelayBriefSchema>

export const certRefSchema = z.object({
  id: z.number().int(),
  name: z.string(),
  domains: z.array(z.string()).default([]),
  not_after: z.number().int(),
})
export type CertRef = z.infer<typeof certRefSchema>

export const xhttpSplitSchema = z.object({
  download_inbound_id: z.number().int(),
  download_inbound_tag: z.string().optional(),
  cdn_host: z.string(),
  cdn_port: z.number().int(),
  download_host: z.string().optional(),
})
export type XhttpSplit = z.infer<typeof xhttpSplitSchema>

export const xhttpSplitReqSchema = z.object({
  download_inbound_id: z.number().int(),
  cdn_host: z.string(),
  cdn_port: z.number().int(),
  download_host: z.string().optional(),
})
export type XhttpSplitReq = z.infer<typeof xhttpSplitReqSchema>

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
  vless_encryption: z.string().optional(),
  cert_info: certInfoSchema.nullable().optional(),
  cert_ref: certRefSchema.nullable().optional(),
  xhttp_split: xhttpSplitSchema.nullable().optional(),
  warnings: z.array(z.string()).nullable().optional(),
  user_ports: z.array(inboundUserPortSchema).nullable().optional(),
  relay_count: z.number().int().optional(),
  relays: z
    .array(inboundRelayBriefSchema)
    .nullish()
    .transform((v) => v ?? []),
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
  xhttp_split: xhttpSplitReqSchema.nullable().optional(),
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
  xhttp_split: xhttpSplitReqSchema.nullable().optional(),
})
export type UpdateInboundRequest = z.infer<typeof updateInboundRequestSchema>

export const realityKeypairResponseSchema = z.object({
  private_key: z.string(),
  public_key: z.string(),
})
export type RealityKeypairResponse = z.infer<typeof realityKeypairResponseSchema>

export const vlessEncKeypairResponseSchema = z.object({
  mode: z.string(),
  decryption: z.string(),
  encryption: z.string(),
})
export type VlessEncKeypairResponse = z.infer<typeof vlessEncKeypairResponseSchema>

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

// ==================== Forwards & Relays（internal/master/server/forwards.go & F1b） ====================

export const forwardNetworkSchema = z.enum(['tcp', 'udp', 'tcp+udp'])
export type ForwardNetwork = z.infer<typeof forwardNetworkSchema>

export const forwardBalanceSchema = z.enum(['roundrobin', 'iphash', 'failover'])
export type ForwardBalance = z.infer<typeof forwardBalanceSchema>

export const forwardKindSchema = z.enum(['generic', 'relay'])
export type ForwardKind = z.infer<typeof forwardKindSchema>

export const forwardTargetSchema = z.object({
  addr: z.string(),
  weight: z.number().int().default(1),
})
export type ForwardTarget = z.infer<typeof forwardTargetSchema>

export const targetHealthSchema = z.object({
  addr: z.string(),
  ok: z.boolean(),
  error: z.string().optional().default(''),
  latency_ms: z.number().int().optional().default(0),
  checked_at: z.number().int().optional().default(0),
})
export type TargetHealth = z.infer<typeof targetHealthSchema>

export const relayInboundSummarySchema = z.object({
  id: z.number().int(),
  node_id: z.number().int(),
  node_name: z.string(),
  protocol: z.string(),
  port: z.number().int(),
  name: z.string().optional().default(''),
  tag: z.string().optional().default(''),
})
export type RelayInboundSummary = z.infer<typeof relayInboundSummarySchema>

export const forwardSchema = z.object({
  id: z.number().int(),
  node_id: z.number().int(),
  node_name: z.string(),
  tag: z.string(),
  name: z.string(),
  kind: forwardKindSchema.optional().default('generic'),
  relay_inbound_id: z.number().int().nullish(),
  relay_inbound: relayInboundSummarySchema.nullish(),
  listen: z.string(),
  port: z.number().int(),
  network: forwardNetworkSchema,
  targets: z
    .array(forwardTargetSchema)
    .nullish()
    .transform((v) => v ?? []),
  balance: forwardBalanceSchema,
  health_check: z.boolean(),
  conn_log: z.boolean(),
  udp_idle_sec: z.number().int(),
  enabled: z.boolean(),
  remark: z.string().default(''),
  status: z.string(), // ok | error | offline | landing_disabled
  error: z.string().optional().default(''),
  health: z
    .array(targetHealthSchema)
    .nullish()
    .transform((v) => v ?? []),
  today_up: z.number().int().default(0),
  today_down: z.number().int().default(0),
  month_up: z.number().int().default(0),
  month_down: z.number().int().default(0),
  created_at: z.number().int().default(0),
  updated_at: z.number().int().default(0),
})
export type Forward = z.infer<typeof forwardSchema>

export const forwardsListResponseSchema = z.object({
  forwards: z
    .array(forwardSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type ForwardsListResponse = z.infer<typeof forwardsListResponseSchema>

export const createForwardRequestSchema = z.object({
  node_id: z.number().int().positive(),
  name: z.string().trim().min(1),
  listen: z.string().optional(),
  port: z.number().int().min(1).max(65535),
  network: forwardNetworkSchema,
  targets: z.array(forwardTargetSchema).min(1).max(16),
  balance: forwardBalanceSchema,
  health_check: z.boolean(),
  conn_log: z.boolean(),
  udp_idle_sec: z.number().int().optional(),
  enabled: z.boolean().optional(),
  remark: z.string().optional(),
})
export type CreateForwardRequest = z.infer<typeof createForwardRequestSchema>

export const updateForwardRequestSchema = z.object({
  name: z.string().trim().min(1).optional(),
  listen: z.string().optional(),
  port: z.number().int().min(1).max(65535).optional(),
  network: forwardNetworkSchema.optional(),
  targets: z.array(forwardTargetSchema).min(1).max(16).optional(),
  balance: forwardBalanceSchema.optional(),
  health_check: z.boolean().optional(),
  conn_log: z.boolean().optional(),
  udp_idle_sec: z.number().int().optional(),
  enabled: z.boolean().optional(),
  remark: z.string().optional(),
})
export type UpdateForwardRequest = z.infer<typeof updateForwardRequestSchema>

export const forwardConnLogSchema = z.object({
  id: z.number().int(),
  ts: z.number().int(),
  forward_id: z.number().int(),
  forward_name: z.string().optional().default(''),
  node_id: z.number().int().optional().default(0),
  node_name: z.string().optional().default(''),
  network: z.string(),
  source: z.string(),
  target: z.string(),
})
export type ForwardConnLog = z.infer<typeof forwardConnLogSchema>

export const forwardConnLogsResponseSchema = z.object({
  logs: z
    .array(forwardConnLogSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type ForwardConnLogsResponse = z.infer<typeof forwardConnLogsResponseSchema>

export const inboundRelaysResponseSchema = z.object({
  relays: z
    .array(forwardSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type InboundRelaysResponse = z.infer<typeof inboundRelaysResponseSchema>

export const deleteInboundResponseSchema = z.object({
  ok: z.boolean(),
  deleted_relays: z
    .array(inboundRelayBriefSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type DeleteInboundResponse = z.infer<typeof deleteInboundResponseSchema>

export const createInboundRelaysRequestSchema = z.object({
  items: z
    .array(
      z.object({
        node_id: z.number().int().positive(),
        port: z.number().int().min(0).max(65535).optional(),
        listen: z.string().optional(),
        name: z.string().optional(),
      }),
    )
    .min(1),
})
export type CreateInboundRelaysRequest = z.infer<typeof createInboundRelaysRequestSchema>

export const relayPortSuggestItemSchema = z.object({
  node_id: z.number().int(),
  node_name: z.string().optional().default(''),
  port: z.number().int(),
  conflict_avoided: z.boolean().optional().default(false),
})
export type RelayPortSuggestItem = z.infer<typeof relayPortSuggestItemSchema>

export const relayPortSuggestResponseSchema = z.object({
  suggestions: z
    .array(relayPortSuggestItemSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type RelayPortSuggestResponse = z.infer<typeof relayPortSuggestResponseSchema>

// ==================== Certificates, DNS Credentials & ACME（internal/master/server/certificates.go） ====================

export const certInboundRefSchema = z.object({
  inbound_id: z.number().int(),
  node_id: z.number().int(),
  node_name: z.string(),
  tag: z.string(),
  protocol: z.string(),
  port: z.number().int(),
})
export type CertInboundRef = z.infer<typeof certInboundRefSchema>

export const certificateSourceSchema = z.enum(['upload', 'selfsigned', 'acme'])
export type CertificateSource = z.infer<typeof certificateSourceSchema>

export const certificateSchema = z.object({
  id: z.number().int(),
  name: z.string(),
  domains: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
  source: z.string(),
  not_before: z.number().int(),
  not_after: z.number().int(),
  issuer: z.string().default(''),
  fingerprint_sha256: z.string().default(''),
  acme_account_id: z.number().int().optional().default(0),
  dns_credential_id: z.number().int().optional().default(0),
  auto_renew: z.boolean().default(false),
  last_renew_at: z.number().int().optional().default(0),
  next_renew_at: z.number().int().optional().default(0),
  last_error: z.string().optional().default(''),
  renew_failures: z.number().int().optional().default(0),
  needs_reentry: z.boolean().default(false),
  in_use_count: z.number().int().default(0),
  expiring_soon: z.boolean().default(false),
  inbounds: z
    .array(certInboundRefSchema)
    .nullish()
    .transform((v) => v ?? []),
  created_at: z.number().int().default(0),
  updated_at: z.number().int().default(0),
})
export type Certificate = z.infer<typeof certificateSchema>

export const certificatesListResponseSchema = z.object({
  certificates: z
    .array(certificateSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type CertificatesListResponse = z.infer<typeof certificatesListResponseSchema>

export const certTaskStatusSchema = z.enum(['pending', 'running', 'succeeded', 'failed'])
export type CertTaskStatus = z.infer<typeof certTaskStatusSchema>

export const certTaskSchema = z.object({
  id: z.string(),
  kind: z.string(),
  status: certTaskStatusSchema,
  cert_id: z.number().int().optional().default(0),
  error: z.string().optional().default(''),
  logs: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
  created_at: z.number().int().default(0),
  updated_at: z.number().int().default(0),
})
export type CertTask = z.infer<typeof certTaskSchema>

export const certTaskAcceptedSchema = z.object({
  task_id: z.string(),
  status: certTaskStatusSchema,
})
export type CertTaskAccepted = z.infer<typeof certTaskAcceptedSchema>

export const dnsCredentialSchema = z.object({
  id: z.number().int(),
  name: z.string(),
  provider: z.string(),
  zone_hint: z.string().optional().default(''),
  needs_reentry: z.boolean().default(false),
  created_at: z.number().int().default(0),
})
export type DNSCredential = z.infer<typeof dnsCredentialSchema>

export const dnsCredentialsListResponseSchema = z.object({
  credentials: z
    .array(dnsCredentialSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type DNSCredentialsListResponse = z.infer<typeof dnsCredentialsListResponseSchema>

export const cloudflareZoneSchema = z.object({
  id: z.string(),
  name: z.string(),
  status: z.string(),
})
export type CloudflareZone = z.infer<typeof cloudflareZoneSchema>

export const verifyDNSCredentialResponseSchema = z.object({
  ok: z.boolean(),
  zones: z
    .array(cloudflareZoneSchema)
    .nullish()
    .transform((v) => v ?? []),
  error: z.string().optional().default(''),
})
export type VerifyDNSCredentialResponse = z.infer<typeof verifyDNSCredentialResponseSchema>

export const acmeConfigSchema = z.object({
  directory_url: z.string(),
  default_email: z.string().default(''),
})
export type ACMEConfig = z.infer<typeof acmeConfigSchema>
