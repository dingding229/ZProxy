import { z } from 'zod'

export const subNodeKindSchema = z.enum(['direct', 'relay', 'external'])
export type SubNodeKind = z.infer<typeof subNodeKindSchema>

const rawSubNodeSchema = z.object({
  id: z.number().int(),
  kind: subNodeKindSchema,
  inbound_id: z.number().int(),
  forward_id: z.number().int().nullish(),
  ext_entry_id: z.number().int().nullish(),
  name: z.string().optional().default(''),
  default_name: z.string().optional().default(''),
  display_name: z.string().optional().default(''),
  visible: z.boolean().default(true),
  sort: z.number().int().default(0),
  created_at: z.number().int().default(0),
  updated_at: z.number().int().default(0),
  landing_node_id: z.number().int().optional(),
  landing_node_name: z.string().optional(),
  landing_node_address: z.string().optional(),
  landing_node_enabled: z.boolean().optional(),
  node_id: z.number().int().optional(),
  node_name: z.string().optional(),
  node_address: z.string().optional(),
  node_enabled: z.boolean().optional(),
  inbound_tag: z.string().default(''),
  inbound_name: z.string().default(''),
  inbound_protocol: z.string().optional(),
  protocol: z.string().optional(),
  inbound_port: z.number().int().default(0),
  inbound_port_end: z.number().int().optional().default(0),
  inbound_enabled: z.boolean().default(true),
  relay_node_id: z.number().int().optional().default(0),
  relay_node_name: z.string().optional().default(''),
  relay_node_address: z.string().optional().default(''),
  relay_node_enabled: z.boolean().optional().default(false),
  forward_name: z.string().optional().default(''),
  forward_port: z.number().int().optional().default(0),
  forward_port_end: z.number().int().optional().default(0),
  forward_enabled: z.boolean().optional().default(false),
  ext_entry_name: z.string().optional().default(''),
  ext_entry_host: z.string().optional().default(''),
  ext_entry_port: z.number().int().optional().default(0),
  ext_entry_port_end: z.number().int().optional().default(0),
  ext_entry_enabled: z.boolean().optional().default(false),
  ext_entry_target_forward_id: z.number().int().nullish(),
  ext_entry_user_id: z
    .number()
    .int()
    .nullish()
    .transform((v) => (v && v > 0 ? v : null)),
  ext_entry_user_name: z.string().optional().default(''),
  user_port: z.number().int().optional().default(0),
  mapped_port: z.number().int().optional().default(0),
  plan_ids: z
    .array(z.number().int())
    .nullish()
    .transform((v) => v ?? []),
})

export const subNodeSchema = rawSubNodeSchema.transform((v) => ({
  id: v.id,
  kind: v.kind,
  inbound_id: v.inbound_id,
  forward_id: v.forward_id,
  ext_entry_id: v.ext_entry_id,
  name: v.name,
  default_name: v.default_name,
  display_name: v.display_name,
  visible: v.visible,
  sort: v.sort,
  created_at: v.created_at,
  updated_at: v.updated_at,
  node_id: v.landing_node_id ?? v.node_id ?? 0,
  node_name: v.landing_node_name ?? v.node_name ?? '',
  node_address: v.landing_node_address ?? v.node_address ?? '',
  node_enabled: v.landing_node_enabled ?? v.node_enabled ?? true,
  inbound_tag: v.inbound_tag,
  inbound_name: v.inbound_name,
  protocol: v.inbound_protocol ?? v.protocol ?? '',
  inbound_port: v.inbound_port,
  inbound_port_end: v.inbound_port_end,
  inbound_enabled: v.inbound_enabled,
  relay_node_id: v.relay_node_id,
  relay_node_name: v.relay_node_name,
  relay_node_address: v.relay_node_address,
  relay_node_enabled: v.relay_node_enabled,
  forward_name: v.forward_name,
  forward_port: v.forward_port,
  forward_port_end: v.forward_port_end,
  forward_enabled: v.forward_enabled,
  ext_entry_name: v.ext_entry_name,
  ext_entry_host: v.ext_entry_host,
  ext_entry_port: v.ext_entry_port,
  ext_entry_port_end: v.ext_entry_port_end,
  ext_entry_enabled: v.ext_entry_enabled,
  ext_entry_target_forward_id: v.ext_entry_target_forward_id,
  ext_entry_user_id: v.ext_entry_user_id,
  ext_entry_user_name: v.ext_entry_user_name,
  user_port: v.user_port,
  mapped_port: v.mapped_port,
  plan_ids: v.plan_ids,
}))
export type SubNode = z.infer<typeof subNodeSchema>

export const subNodesListResponseSchema = z.object({
  sub_nodes: z
    .array(subNodeSchema)
    .nullish()
    .transform((v) => v ?? []),
})

export interface ListSubNodesParams {
  node_id?: number
  inbound_id?: number
  kind?: SubNodeKind | ''
  visible?: boolean
}

export interface UpdateSubNodeInput {
  visible?: boolean
  sort?: number
  name?: string
}

export interface SubNodeSortItem {
  id: number
  sort: number
}

export const regenerateSubNodeItemSchema = z.object({
  id: z.number().int(),
  kind: subNodeKindSchema,
  inbound_id: z.number().int().optional().default(0),
  old_name: z.string().default(''),
  new_name: z.string().default(''),
  changed: z.boolean().default(false),
  custom: z.boolean().default(false),
  inbound_name_custom: z.boolean().optional().default(false),
  cascaded: z.boolean().optional().default(false),
})
export type RegenerateSubNodeItem = z.infer<typeof regenerateSubNodeItemSchema>

export const regenerateSubNodeNamesResponseSchema = z.object({
  dry_run: z.boolean().default(false),
  items: z
    .array(regenerateSubNodeItemSchema)
    .nullish()
    .transform((v) => v ?? []),
  cascaded_items: z
    .array(regenerateSubNodeItemSchema)
    .nullish()
    .transform((v) => v ?? []),
  changed_count: z.number().int().optional().default(0),
  custom_count: z.number().int().optional().default(0),
  inbound_custom_count: z.number().int().optional().default(0),
  updated_count: z.number().int().optional().default(0),
  updated_sub_nodes: z.number().int().optional().default(0),
  updated_inbounds: z.number().int().optional().default(0),
})
export type RegenerateSubNodeNamesResponse = z.infer<typeof regenerateSubNodeNamesResponseSchema>

export interface RegenerateSubNodeNamesInput {
  dry_run: boolean
  ids?: number[]
}
