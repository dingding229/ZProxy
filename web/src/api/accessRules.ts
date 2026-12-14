import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { requestJSON } from './http'
import {
  accessRuleSchema,
  accessRulesListResponseSchema,
  accessRuleTestResponseSchema,
  kickUserOnlineIPResponseSchema,
  okResponseSchema,
  userOnlineIPsResponseSchema,
  type AccessRule,
  type AccessRuleTestResponse,
  type SaveAccessRuleRequest,
  type UnsupportedRegexNode,
  type UserOnlineIPsResponse,
} from './types'

// ==================== V9B 在线 IP ====================

export const onlineIPKeys = {
  byUser: (userId: number) => ['users', userId, 'online-ips'] as const,
}

export function getUserOnlineIPs(userId: number): Promise<UserOnlineIPsResponse> {
  return requestJSON(`api/users/${userId}/online-ips`, userOnlineIPsResponseSchema)
}

export function kickUserOnlineIP(userId: number, ip: string, durationSec = 600) {
  return requestJSON(`api/users/${userId}/online-ips/kick`, kickUserOnlineIPResponseSchema, {
    method: 'POST',
    body: { ip, duration_sec: durationSec },
  })
}

export function useUserOnlineIPs(userId: number, options?: { refetchInterval?: number | false }) {
  return useQuery({
    queryKey: onlineIPKeys.byUser(userId),
    queryFn: () => getUserOnlineIPs(userId),
    enabled: Number.isFinite(userId) && userId > 0,
    refetchInterval: options?.refetchInterval ?? 15000,
  })
}

export function useKickUserOnlineIP(userId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (payload: { ip: string; duration_sec?: number }) =>
      kickUserOnlineIP(userId, payload.ip, payload.duration_sec),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: onlineIPKeys.byUser(userId) })
      void qc.invalidateQueries({ queryKey: ['users', 'detail', userId] })
      void qc.invalidateQueries({ queryKey: ['users', 'list'] })
      void qc.invalidateQueries({ queryKey: ['conns'] })
    },
  })
}

// ==================== V9C 访问控制规则 ====================

export const accessRuleKeys = {
  all: ['access-rules'] as const,
  byUser: (userId: number) => ['access-rules', 'user', userId] as const,
}

export async function listAccessRulesWithMeta(): Promise<{
  rules: AccessRule[]
  unsupportedRegexNodes: UnsupportedRegexNode[]
}> {
  const res = await requestJSON('api/access-rules', accessRulesListResponseSchema)
  return {
    rules: res.rules,
    unsupportedRegexNodes: res.unsupported_regex_nodes,
  }
}

export async function listAccessRules(): Promise<AccessRule[]> {
  const res = await listAccessRulesWithMeta()
  return res.rules
}

export async function listUserEffectiveAccessRules(userId: number): Promise<AccessRule[]> {
  const res = await requestJSON(`api/users/${userId}/access-rules`, accessRulesListResponseSchema)
  return res.rules
}

export function createAccessRule(body: SaveAccessRuleRequest): Promise<AccessRule> {
  return requestJSON('api/access-rules', accessRuleSchema, { method: 'POST', body })
}

export function updateAccessRule(
  id: number,
  body: Partial<SaveAccessRuleRequest>,
): Promise<AccessRule> {
  return requestJSON(`api/access-rules/${id}`, accessRuleSchema, { method: 'PUT', body })
}

export function deleteAccessRule(id: number) {
  return requestJSON(`api/access-rules/${id}`, okResponseSchema, { method: 'DELETE' })
}

export async function reorderAccessRules(ids: number[]): Promise<AccessRule[]> {
  const res = await requestJSON('api/access-rules/reorder', accessRulesListResponseSchema, {
    method: 'POST',
    body: { ids },
  })
  return res.rules
}

export function testAccessRules(body: {
  user_id?: number
  host?: string
  ip?: string
  port?: number
  protocol?: string
}): Promise<AccessRuleTestResponse> {
  return requestJSON('api/access-rules/test', accessRuleTestResponseSchema, {
    method: 'POST',
    body,
  })
}

export function useAccessRules() {
  return useQuery({
    queryKey: accessRuleKeys.all,
    queryFn: listAccessRules,
  })
}

export function useAccessRulesWithMeta() {
  return useQuery({
    queryKey: [...accessRuleKeys.all, 'meta'] as const,
    queryFn: listAccessRulesWithMeta,
  })
}

export function useUserEffectiveAccessRules(userId: number) {
  return useQuery({
    queryKey: accessRuleKeys.byUser(userId),
    queryFn: () => listUserEffectiveAccessRules(userId),
    enabled: Number.isFinite(userId) && userId > 0,
  })
}

export function useCreateAccessRule() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: createAccessRule,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: accessRuleKeys.all })
    },
  })
}

export function useUpdateAccessRule() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, body }: { id: number; body: Partial<SaveAccessRuleRequest> }) =>
      updateAccessRule(id, body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: accessRuleKeys.all })
    },
  })
}

export function useDeleteAccessRule() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: deleteAccessRule,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: accessRuleKeys.all })
    },
  })
}

export function useReorderAccessRules() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: reorderAccessRules,
    onSuccess: (rules) => {
      qc.setQueryData(accessRuleKeys.all, rules)
      void qc.invalidateQueries({ queryKey: ['access-rules', 'user'] })
    },
  })
}

export function useTestAccessRules() {
  return useMutation({
    mutationFn: testAccessRules,
  })
}
