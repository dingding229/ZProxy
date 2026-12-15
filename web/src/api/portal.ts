import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { ApiError, request, requestJSON } from '@/api/http'

export const portalConfigSchema = z.object({
  admin_path_custom: z.boolean().default(false),
  portal_base: z.string().default('/portal'),
  portal_path: z.string().optional().default(''),
  status_page_enabled: z.boolean().optional().default(false),
})
export type PortalConfig = z.infer<typeof portalConfigSchema>

export const portalUserSchema = z.object({
  id: z.number().int(),
  name: z.string(),
  enabled: z.boolean(),
  totp_enabled: z.boolean().default(false),
  last_active_at: z.number().int().default(0),
})
export type PortalUser = z.infer<typeof portalUserSchema>

export const portalMeSchema = z.object({
  user: portalUserSchema,
})

export const portalLoginRespSchema = z.object({
  user: portalUserSchema.optional(),
  totp_required: z.boolean().optional(),
  pending_token: z.string().optional(),
  used_recovery_code: z.boolean().optional(),
  recovery_codes_left: z.number().int().optional(),
})
export type PortalLoginResp = z.infer<typeof portalLoginRespSchema>

export const portalPlanSchema = z.object({
  id: z.number().int(),
  plan_name: z.string(),
  status: z.string(),
  quota_bytes: z.number(),
  used_bytes: z.number(),
  remaining_bytes: z.number(),
  expires_at: z.number(),
  period_kind: z.string(),
  period_start: z.number().default(0),
  next_reset_at: z.number(),
  rate_mbps: z.number().default(0),
})
export type PortalPlan = z.infer<typeof portalPlanSchema>

export const portalDailyPointSchema = z.object({
  ts: z.number(),
  up: z.number(),
  down: z.number(),
})

export const portalOverviewSchema = z.object({
  user: portalUserSchema,
  plans: z
    .array(portalPlanSchema)
    .nullish()
    .transform((v) => v ?? []),
  total_quota: z.number().default(0),
  total_used: z.number().default(0),
  unlimited: z.boolean().default(false),
  total_up: z.number().default(0),
  total_down: z.number().default(0),
  daily_30d: z
    .array(portalDailyPointSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type PortalOverview = z.infer<typeof portalOverviewSchema>

export const portalSubTargetSchema = z.object({
  name: z.string(),
  display_name: z.string(),
  implemented: z.boolean(),
  url: z.string(),
})

export const portalSubscriptionSchema = z.object({
  url: z.string(),
  sub_entries: z.string().default('both'),
  socks_user: z.string().optional().default(''),
  socks_pass: z.string().optional().default(''),
  targets: z
    .array(portalSubTargetSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type PortalSubscription = z.infer<typeof portalSubscriptionSchema>

export const portalOnlineDevicesSchema = z.object({
  available: z.boolean().default(false),
  devices: z
    .array(
      z.object({
        ip: z.string(),
        location: z.string().optional(),
        conns: z.number().optional(),
        last_seen_at: z.number().optional(),
      }),
    )
    .nullish()
    .transform((v) => v ?? []),
  online_conns: z.number().default(0),
})
export type PortalOnlineDevices = z.infer<typeof portalOnlineDevicesSchema>

export const portalSessionSchema = z.object({
  id: z.number().int(),
  ip: z.string(),
  user_agent: z.string(),
  created_at: z.number(),
  expires_at: z.number(),
  last_seen_at: z.number(),
  current: z.boolean(),
})
export type PortalSession = z.infer<typeof portalSessionSchema>

export const portalSessionsRespSchema = z.object({
  sessions: z
    .array(portalSessionSchema)
    .nullish()
    .transform((v) => v ?? []),
})

export const portalTOTPSetupRespSchema = z.object({
  secret: z.string(),
  otpauth_uri: z.string(),
})

export const portalTOTPConfirmRespSchema = z.object({
  ok: z.boolean(),
  recovery_codes: z.array(z.string()),
})

export const portalKeys = {
  config: ['portal', 'config'] as const,
  me: ['portal', 'me'] as const,
  overview: ['portal', 'overview'] as const,
  subscription: ['portal', 'subscription'] as const,
  onlineDevices: ['portal', 'online-devices'] as const,
  sessions: ['portal', 'sessions'] as const,
}

export function usePortalConfig(enabled = true) {
  return useQuery({
    queryKey: portalKeys.config,
    queryFn: () =>
      requestJSON('api/portal/config', portalConfigSchema, {
        portal: true,
        skipAuthRedirect: true,
      }),
    enabled,
    staleTime: 60_000,
    retry: false,
  })
}

export function usePortalMe(enabled = true) {
  return useQuery({
    queryKey: portalKeys.me,
    queryFn: () =>
      requestJSON('api/portal/me', portalMeSchema, {
        portal: true,
        skipAuthRedirect: true,
      }),
    enabled,
    retry: false,
  })
}

export function usePortalLogin() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: { username: string; password: string }) =>
      requestJSON('api/portal/auth/login', portalLoginRespSchema, {
        method: 'POST',
        body,
        portal: true,
        skipAuthRedirect: true,
      }),
    onSuccess: (data) => {
      if (data.user) {
        qc.setQueryData(portalKeys.me, { user: data.user })
      }
    },
  })
}

export function usePortalLoginTOTP() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: { pending_token: string; code: string }) =>
      requestJSON('api/portal/auth/login/totp', portalLoginRespSchema, {
        method: 'POST',
        body,
        portal: true,
        skipAuthRedirect: true,
      }),
    onSuccess: (data) => {
      if (data.user) {
        qc.setQueryData(portalKeys.me, { user: data.user })
      }
    },
  })
}

export function usePortalLogout() {
  const qc = useQueryClient()
  const clearPortalSessionCache = () => {
    qc.setQueryData(portalKeys.me, null)
    qc.removeQueries({
      queryKey: ['portal'],
      predicate: (q) => q.queryKey[1] !== 'config' && q.queryKey[1] !== 'me',
    })
  }
  return useMutation({
    mutationFn: () =>
      request('api/portal/auth/logout', {
        method: 'POST',
        body: {},
        portal: true,
        skipAuthRedirect: true,
      }),
    onSuccess: clearPortalSessionCache,
    onError: (err) => {
      // 会话已过期/被踢出时（401）同样清理本地登录态回到门户登录页；5xx/网络异常则保留当前页并由调用方提示错误
      if (err instanceof ApiError && err.status === 401) {
        clearPortalSessionCache()
      }
    },
  })
}

export function usePortalOverview(enabled = true) {
  return useQuery({
    queryKey: portalKeys.overview,
    queryFn: ({ signal }) =>
      requestJSON('api/portal/overview', portalOverviewSchema, {
        portal: true,
        signal,
      }),
    enabled,
  })
}

export function usePortalSubscription(enabled = true) {
  return useQuery({
    queryKey: portalKeys.subscription,
    queryFn: ({ signal }) =>
      requestJSON('api/portal/subscription', portalSubscriptionSchema, {
        portal: true,
        signal,
      }),
    enabled,
  })
}

export function usePortalResetSubToken() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (password: string) =>
      request<{ sub_token: string; url: string }>('api/portal/subscription/reset', {
        method: 'POST',
        body: { password },
        portal: true,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: portalKeys.subscription })
    },
  })
}

export function usePortalOnlineDevices(enabled = true) {
  return useQuery({
    queryKey: portalKeys.onlineDevices,
    queryFn: ({ signal }) =>
      requestJSON('api/portal/online-devices', portalOnlineDevicesSchema, {
        portal: true,
        signal,
      }),
    enabled,
  })
}

export function usePortalChangePassword() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: { old_password: string; new_password: string; code?: string }) =>
      request('api/portal/password', {
        method: 'PUT',
        body,
        portal: true,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: portalKeys.sessions })
    },
  })
}

export function usePortalSessions(enabled = true) {
  return useQuery({
    queryKey: portalKeys.sessions,
    queryFn: ({ signal }) =>
      requestJSON('api/portal/sessions', portalSessionsRespSchema, {
        portal: true,
        signal,
      }),
    enabled,
  })
}

export function usePortalDeleteSession() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) =>
      request(`api/portal/sessions/${id}`, {
        method: 'DELETE',
        body: {},
        portal: true,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: portalKeys.sessions })
    },
  })
}

export function usePortalRevokeOtherSessions() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () =>
      request('api/portal/sessions/revoke-others', {
        method: 'POST',
        body: {},
        portal: true,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: portalKeys.sessions })
    },
  })
}

export function usePortalTOTPSetup() {
  return useMutation({
    mutationFn: (password: string) =>
      requestJSON('api/portal/totp/setup', portalTOTPSetupRespSchema, {
        method: 'POST',
        body: { password },
        portal: true,
      }),
  })
}

export function usePortalTOTPConfirm() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (code: string) =>
      requestJSON('api/portal/totp/confirm', portalTOTPConfirmRespSchema, {
        method: 'POST',
        body: { code },
        portal: true,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: portalKeys.me })
    },
  })
}

export function usePortalTOTPDisable() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: { password: string; code: string }) =>
      request('api/portal/totp/disable', {
        method: 'POST',
        body,
        portal: true,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: portalKeys.me })
    },
  })
}
