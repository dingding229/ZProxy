import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { ApiError, request, requestJSON } from './http'

export interface AdminUser {
  id: number
  username: string
  totp_enabled?: boolean
  recovery_codes_left?: number
}

export const loginResponseSchema = z.union([
  z.object({
    totp_required: z.literal(true),
    challenge: z.string(),
  }),
  z.object({
    totp_required: z.literal(false).optional(),
    user: z.object({
      id: z.number().int(),
      username: z.string(),
    }),
  }),
])
export type LoginResponse = z.infer<typeof loginResponseSchema>

export const loginTotpResponseSchema = z.object({
  user: z.object({
    id: z.number().int(),
    username: z.string(),
  }),
})
export type LoginTotpResponse = z.infer<typeof loginTotpResponseSchema>

export const setupStatusResponseSchema = z.object({
  needs_setup: z.boolean(),
})
export type SetupStatusResponse = z.infer<typeof setupStatusResponseSchema>

export const setupAdminResponseSchema = z.object({
  user: z.object({
    id: z.number().int(),
    username: z.string(),
  }),
})
export type SetupAdminResponse = z.infer<typeof setupAdminResponseSchema>

export const totpSetupResponseSchema = z.object({
  secret: z.string(),
  otpauth_uri: z.string(),
})
export type TOTPSetupResponse = z.infer<typeof totpSetupResponseSchema>

export const totpRecoveryCodesResponseSchema = z.object({
  recovery_codes: z.array(z.string()),
})
export type TOTPRecoveryCodesResponse = z.infer<typeof totpRecoveryCodesResponseSchema>

export const loginHistoryItemSchema = z.object({
  id: z.number().int(),
  time: z.number().int(),
  actor: z.string(),
  action: z.string(),
  ip: z.string(),
  user_agent: z.string().optional().default(''),
  result: z.string(), // "success" | "failed"
  reason: z.string().optional().default(''),
  recovery_codes_left: z.number().int().optional(),
})
export type LoginHistoryItem = z.infer<typeof loginHistoryItemSchema>

export const loginHistoryResponseSchema = z.object({
  history: z
    .array(loginHistoryItemSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type LoginHistoryResponse = z.infer<typeof loginHistoryResponseSchema>

export const authKeys = {
  me: ['auth', 'me'] as const,
  setupStatus: ['auth', 'setup-status'] as const,
  loginHistory: (params: { before_id?: number; limit?: number } = {}) =>
    ['auth', 'login-history', params] as const,
}

export const authApi = {
  async setupStatus(): Promise<SetupStatusResponse> {
    try {
      return await requestJSON('api/auth/setup', setupStatusResponseSchema, {
        skipAuthRedirect: true,
      })
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        return { needs_setup: false }
      }
      throw err
    }
  },
  setupAdmin(setupKey: string, username: string, password: string): Promise<SetupAdminResponse> {
    return requestJSON('api/auth/setup', setupAdminResponseSchema, {
      method: 'POST',
      body: { setup_key: setupKey, username, password },
      skipAuthRedirect: true,
    })
  },
  login(username: string, password: string): Promise<LoginResponse> {
    return requestJSON('api/auth/login', loginResponseSchema, {
      method: 'POST',
      body: { username, password },
      skipAuthRedirect: true,
    })
  },
  loginTOTP(challenge: string, code: string): Promise<LoginTotpResponse> {
    return requestJSON('api/auth/login/totp', loginTotpResponseSchema, {
      method: 'POST',
      body: { challenge, code },
      skipAuthRedirect: true,
    })
  },
  logout() {
    return request<{ ok: boolean }>('api/auth/logout', {
      method: 'POST',
      body: JSON.stringify({}),
      skipAuthRedirect: true,
    })
  },
  me(skipAuthRedirect = false) {
    return request<AdminUser>('api/auth/me', { skipAuthRedirect })
  },
  changePassword(oldPassword: string, newPassword: string, code?: string) {
    const payload: Record<string, string> = {
      old_password: oldPassword,
      new_password: newPassword,
    }
    if (code && code.trim()) {
      payload.code = code.trim()
    }
    return request<{ ok: boolean }>('api/auth/password', {
      method: 'PUT',
      body: payload,
    })
  },
  totpSetup(password: string): Promise<TOTPSetupResponse> {
    return requestJSON('api/auth/totp/setup', totpSetupResponseSchema, {
      method: 'POST',
      body: { password },
    })
  },
  totpEnable(code: string): Promise<TOTPRecoveryCodesResponse> {
    return requestJSON('api/auth/totp/enable', totpRecoveryCodesResponseSchema, {
      method: 'POST',
      body: { code },
    })
  },
  totpDisable(password: string, code: string) {
    return request<{ ok: boolean }>('api/auth/totp/disable', {
      method: 'POST',
      body: { password, code },
    })
  },
  totpRegenerateRecoveryCodes(password: string, code: string): Promise<TOTPRecoveryCodesResponse> {
    return requestJSON('api/auth/totp/recovery-codes', totpRecoveryCodesResponseSchema, {
      method: 'POST',
      body: { password, code },
    })
  },
  loginHistory(params: { before_id?: number; limit?: number } = {}): Promise<LoginHistoryResponse> {
    const qs = new URLSearchParams()
    if (params.before_id && params.before_id > 0) qs.set('before_id', String(params.before_id))
    if (params.limit && params.limit > 0) qs.set('limit', String(params.limit))
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return requestJSON(`api/auth/login-history${suffix}`, loginHistoryResponseSchema)
  },
}

export function useMe(skipAuthRedirect = true, enabled = true) {
  return useQuery({
    queryKey: authKeys.me,
    queryFn: () => authApi.me(skipAuthRedirect),
    enabled,
    retry: false,
    staleTime: 60_000,
  })
}

export function useSetupStatus() {
  return useQuery({
    queryKey: authKeys.setupStatus,
    queryFn: () => authApi.setupStatus(),
    retry: false,
    staleTime: 0,
  })
}

export function useSetupAdmin() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({
      setupKey,
      username,
      password,
    }: {
      setupKey: string
      username: string
      password: string
    }) => authApi.setupAdmin(setupKey, username, password),
    onSuccess: (res) => {
      qc.setQueryData(authKeys.setupStatus, { needs_setup: false })
      qc.setQueryData(authKeys.me, res.user)
      void qc.invalidateQueries({ queryKey: authKeys.me })
    },
  })
}

export function useLogin() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ username, password }: { username: string; password: string }) =>
      authApi.login(username, password),
    onSuccess: (res) => {
      if (!('totp_required' in res && res.totp_required)) {
        qc.setQueryData(authKeys.me, res.user)
        void qc.invalidateQueries({ queryKey: authKeys.me })
      }
    },
  })
}

export function useLoginTOTP() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ challenge, code }: { challenge: string; code: string }) =>
      authApi.loginTOTP(challenge, code),
    onSuccess: (res) => {
      qc.setQueryData(authKeys.me, res.user)
      void qc.invalidateQueries({ queryKey: authKeys.me })
    },
  })
}

export function useLogout() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => authApi.logout(),
    onSuccess: () => {
      qc.clear()
    },
    onError: (err) => {
      // M33：只有明确成功或确定会话已失效（401）时才清理本地缓存；网络错误或 5xx 保留当前态并提示重试。
      if (err instanceof ApiError && err.status === 401) {
        qc.clear()
      }
    },
  })
}

export function useChangePassword() {
  return useMutation({
    mutationFn: ({
      oldPassword,
      newPassword,
      code,
    }: {
      oldPassword: string
      newPassword: string
      code?: string
    }) => authApi.changePassword(oldPassword, newPassword, code),
  })
}

export function useTOTPSetup() {
  return useMutation({
    mutationFn: (password: string) => authApi.totpSetup(password),
  })
}

export function useTOTPEnable() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (code: string) => authApi.totpEnable(code),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: authKeys.me })
      void qc.invalidateQueries({ queryKey: ['auth', 'login-history'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useTOTPDisable() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ password, code }: { password: string; code: string }) =>
      authApi.totpDisable(password, code),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: authKeys.me })
      void qc.invalidateQueries({ queryKey: ['auth', 'login-history'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useTOTPRegenerateRecoveryCodes() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ password, code }: { password: string; code: string }) =>
      authApi.totpRegenerateRecoveryCodes(password, code),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: authKeys.me })
      void qc.invalidateQueries({ queryKey: ['auth', 'login-history'] })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useLoginHistory(params: { before_id?: number; limit?: number } = {}) {
  return useQuery({
    queryKey: authKeys.loginHistory(params),
    queryFn: () => authApi.loginHistory(params),
  })
}
