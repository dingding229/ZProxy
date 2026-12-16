import { z } from 'zod'
import { PROTOCOL_IDS } from '@/lib/protocols'

const protocolEnum = z.enum(PROTOCOL_IDS)

// ==================== Inbounds（internal/master/server/inbounds.go & wire.go） ====================

export interface ListAllInboundsParams {
  node_id?: number
  protocol?: string
}

export const socks5SettingsSchema = z.object({
  udp: z.boolean(),
  udp_port: z.number().int().optional(),
  udp_fallback_port_start: z.number().int().optional(),
  udp_fallback_port_end: z.number().int().optional(),
})
export type Socks5Settings = z.infer<typeof socks5SettingsSchema>

export const ss2022MethodSchema = z.enum([
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
])
export type SS2022Method = z.infer<typeof ss2022MethodSchema>

export const shadowTLSSettingsSchema = z.object({
  enabled: z.boolean(),
  version: z.number().int().optional(),
  handshake: z.string().optional(),
  strict_mode: z.boolean().optional(),
})
export type ShadowTLSSettings = z.infer<typeof shadowTLSSettingsSchema>

export const ss2022SettingsSchema = z.object({
  method: ss2022MethodSchema,
  server_key: z.string().optional(),
  udp: z.boolean(),
  port_range_start: z.number().int().optional(),
  port_range_end: z.number().int().optional(),
  shadowtls: shadowTLSSettingsSchema.optional(),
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
  shadowtls: shadowTLSSettingsSchema.optional(),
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
  shadowtls: shadowTLSSettingsSchema.optional(),
})
export type SnellSettings = z.infer<typeof snellSettingsSchema>

export const inboundUserPortSchema = z.object({
  user_id: z.number().int(),
  user_name: z.string(),
  port: z.number().int(),
})
export type InboundUserPort = z.infer<typeof inboundUserPortSchema>

export const inboundSocksAccountSchema = z.object({
  user_id: z.number().int(),
  user_name: z.string(),
  enabled: z.boolean().default(true),
  socks_user: z.string(),
  socks_pass: z.string(),
})
export type InboundSocksAccount = z.infer<typeof inboundSocksAccountSchema>

export const inboundSocksAccountsResponseSchema = z.object({
  accounts: z
    .array(inboundSocksAccountSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type InboundSocksAccountsResponse = z.infer<typeof inboundSocksAccountsResponseSchema>

export const inboundSettingsSchema = z.union([
  socks5SettingsSchema,
  ss2022SettingsSchema,
  shadowsocksSettingsSchema,
  vlessSettingsSchema,
  trojanSettingsSchema,
  vmessSettingsSchema,
  hysteria2SettingsSchema,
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
  port_end: z.number().int().optional(),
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
  name: z.string().optional().default(''),
  protocol: z.string(),
  listen: z.string(),
  port: z.number().int(),
  public_port: z.number().int().optional().default(0),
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
  ext_entry_count: z.number().int().optional().default(0),
  access_log: z.boolean(),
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
  name: z.string().max(64).optional(),
  protocol: protocolEnum,
  listen: z.string().optional(),
  port: z.number().int().min(0).max(65535),
  public_port: z.number().int().min(0).max(65535).optional(),
  settings: z.record(z.string(), z.unknown()),
  access_log: z.boolean().optional(),
  enabled: z.boolean().optional(),
  sort: z.number().int().optional(),
  xhttp_split: xhttpSplitReqSchema.nullable().optional(),
})
export type CreateInboundRequest = z.infer<typeof createInboundRequestSchema>

export const updateInboundRequestSchema = z.object({
  tag: z.string().regex(/^[a-z0-9-]{1,32}$/).optional(),
  name: z.string().max(64).optional(),
  protocol: protocolEnum.optional(),
  listen: z.string().optional(),
  port: z.number().int().min(0).max(65535).optional(),
  public_port: z.number().int().min(0).max(65535).optional(),
  settings: z.record(z.string(), z.unknown()).optional(),
  access_log: z.boolean().optional(),
  enabled: z.boolean().optional(),
  sort: z.number().int().optional(),
  xhttp_split: xhttpSplitReqSchema.nullable().optional(),
})
export type UpdateInboundRequest = z.infer<typeof updateInboundRequestSchema>

export const deleteInboundResponseSchema = z.object({
  ok: z.boolean(),
  deleted_relays: z
    .array(inboundRelayBriefSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type DeleteInboundResponse = z.infer<typeof deleteInboundResponseSchema>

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
