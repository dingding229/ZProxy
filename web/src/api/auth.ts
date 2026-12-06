import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './http'

export interface AdminUser {
  id: number
  username: string
}

export const authApi = {
  login(username: string, password: string) {
    return request<{ user: AdminUser }>('api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
      skipAuthRedirect: true,
    })
  },
  logout() {
    return request<{ ok: boolean }>('api/auth/logout', {
      method: 'POST',
      body: JSON.stringify({}),
    })
  },
  me(skipAuthRedirect = false) {
    return request<AdminUser>('api/auth/me', { skipAuthRedirect })
  },
  changePassword(oldPassword: string, newPassword: string) {
    return request<{ ok: boolean }>('api/auth/password', {
      method: 'PUT',
      body: JSON.stringify({ old_password: oldPassword, new_password: newPassword }),
    })
  },
}

export function useMe(skipAuthRedirect = true) {
  return useQuery({
    queryKey: ['auth', 'me'],
    queryFn: () => authApi.me(skipAuthRedirect),
    retry: false,
    staleTime: 60_000,
  })
}

export function useLogin() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ username, password }: { username: string; password: string }) =>
      authApi.login(username, password),
    onSuccess: (res) => {
      qc.setQueryData(['auth', 'me'], res.user)
    },
  })
}

export function useLogout() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => authApi.logout(),
    onSettled: () => {
      qc.clear()
    },
  })
}

export function useChangePassword() {
  return useMutation({
    mutationFn: ({ oldPassword, newPassword }: { oldPassword: string; newPassword: string }) =>
      authApi.changePassword(oldPassword, newPassword),
  })
}
