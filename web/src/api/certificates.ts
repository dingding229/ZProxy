import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ApiError, apiURL, requestJSON } from './http'
import {
  acmeConfigSchema,
  certInboundRefSchema,
  certTaskAcceptedSchema,
  certTaskSchema,
  certificateSchema,
  certificatesListResponseSchema,
  dnsCredentialSchema,
  dnsCredentialsListResponseSchema,
  okResponseSchema,
  verifyDNSCredentialResponseSchema,
  type ACMEConfig,
  type CertInboundRef,
  type CertTask,
  type CertTaskAccepted,
  type Certificate,
  type DNSCredential,
  type VerifyDNSCredentialResponse,
} from './types'
import { z } from 'zod'

export const LETS_ENCRYPT_PRODUCTION = 'https://acme-v02.api.letsencrypt.org/directory'
export const LETS_ENCRYPT_STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory'

export class CertInUseError extends ApiError {
  inbounds: CertInboundRef[]

  constructor(message: string, inbounds: CertInboundRef[]) {
    super(409, 'cert_in_use', message)
    this.name = 'CertInUseError'
    this.inbounds = inbounds
  }
}

export const certKeys = {
  all: ['certificates'] as const,
  detail: (id: number) => ['certificates', id] as const,
  task: (id: string) => ['certificates', 'tasks', id] as const,
  dns: ['dns-credentials'] as const,
  acme: ['acme-settings'] as const,
}

export function useCertificates(options?: { enabled?: boolean; refetchInterval?: number | false }) {
  return useQuery({
    queryKey: certKeys.all,
    queryFn: async () => {
      const res = await requestJSON('api/certificates', certificatesListResponseSchema)
      return res.certificates
    },
    enabled: options?.enabled,
    refetchInterval: options?.refetchInterval,
  })
}

export function useCertificate(id: number, options?: { enabled?: boolean }) {
  return useQuery({
    queryKey: certKeys.detail(id),
    queryFn: () => requestJSON(`api/certificates/${id}`, certificateSchema),
    enabled: (options?.enabled ?? true) && id > 0,
  })
}

export function useCertTask(taskId: string | null) {
  return useQuery<CertTask>({
    queryKey: certKeys.task(taskId ?? ''),
    queryFn: () => requestJSON(`api/certificates/tasks/${encodeURIComponent(taskId!)}`, certTaskSchema),
    enabled: Boolean(taskId),
    refetchInterval: (query) => {
      const status = query.state.data?.status
      if (status === 'succeeded' || status === 'failed') return false
      return 1000
    },
  })
}

export interface UploadCertificateInput {
  name: string
  cert_pem: string
  key_pem: string
}

export function useUploadCertificate() {
  const qc = useQueryClient()
  return useMutation<Certificate, Error, UploadCertificateInput>({
    mutationFn: (body) =>
      requestJSON('api/certificates/upload', certificateSchema, {
        method: 'POST',
        body,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: certKeys.all })
    },
  })
}

export interface SelfSignedCertificateInput {
  name: string
  domains: string[]
  days: number
}

export function useSelfSignedCertificate() {
  const qc = useQueryClient()
  return useMutation<Certificate, Error, SelfSignedCertificateInput>({
    mutationFn: (body) =>
      requestJSON('api/certificates/selfsigned', certificateSchema, {
        method: 'POST',
        body,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: certKeys.all })
    },
  })
}

export interface ACMEIssueCertificateInput {
  name: string
  domains: string[]
  dns_credential_id: number
  email?: string
  auto_renew: boolean
}

export function useACMEIssueCertificate() {
  const qc = useQueryClient()
  return useMutation<CertTaskAccepted, Error, ACMEIssueCertificateInput>({
    mutationFn: (body) =>
      requestJSON('api/certificates/acme', certTaskAcceptedSchema, {
        method: 'POST',
        body,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: certKeys.all })
    },
  })
}

export interface UpdateCertificateInput {
  name?: string
  auto_renew?: boolean
  cert_pem?: string
  key_pem?: string
}

export function useUpdateCertificate(id: number) {
  const qc = useQueryClient()
  return useMutation<Certificate, Error, UpdateCertificateInput>({
    mutationFn: (body) =>
      requestJSON(`api/certificates/${id}`, certificateSchema, {
        method: 'PUT',
        body,
      }),
    onSuccess: (updated) => {
      qc.setQueryData(certKeys.detail(id), updated)
      void qc.invalidateQueries({ queryKey: certKeys.all })
    },
  })
}

export function useRenewCertificate() {
  const qc = useQueryClient()
  return useMutation<CertTaskAccepted, Error, number>({
    mutationFn: (id) =>
      requestJSON(`api/certificates/${id}/renew`, certTaskAcceptedSchema, {
        method: 'POST',
        body: {},
      }),
    onSuccess: (_data, id) => {
      void qc.invalidateQueries({ queryKey: certKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: certKeys.all })
    },
  })
}

export function useDeleteCertificate() {
  const qc = useQueryClient()
  return useMutation<{ ok: boolean }, Error, number>({
    mutationFn: async (id) => {
      const res = await fetch(apiURL(`api/certificates/${id}`), {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
      })
      const text = await res.text()
      let parsed: unknown = null
      if (text) {
        try {
          parsed = JSON.parse(text)
        } catch {
          parsed = null
        }
      }
      if (!res.ok) {
        const obj = parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null
        const errObj =
          obj && obj.error && typeof obj.error === 'object'
            ? (obj.error as { code?: string; message?: string })
            : undefined
        if (res.status === 409 && errObj?.code === 'cert_in_use') {
          const refs = z
            .array(certInboundRefSchema)
            .safeParse(obj?.inbounds)
          throw new CertInUseError(
            errObj.message ?? '该证书正被入站引用，无法删除',
            refs.success ? refs.data : [],
          )
        }
        throw new ApiError(
          res.status,
          errObj?.code ?? 'http_error',
          errObj?.message ?? (res.statusText || `HTTP ${res.status}`),
        )
      }
      return okResponseSchema.parse(parsed)
    },
    onSuccess: (_data, id) => {
      qc.removeQueries({ queryKey: certKeys.detail(id) })
      void qc.invalidateQueries({ queryKey: certKeys.all })
    },
  })
}

// ---------- DNS Credentials ----------

export function useDNSCredentials(options?: { enabled?: boolean }) {
  return useQuery<DNSCredential[]>({
    queryKey: certKeys.dns,
    queryFn: async () => {
      const res = await requestJSON('api/dns-credentials', dnsCredentialsListResponseSchema)
      return res.credentials
    },
    enabled: options?.enabled,
  })
}

export interface CreateDNSCredentialInput {
  name: string
  provider: string
  token: string
  zone_hint?: string
}

export function useCreateDNSCredential() {
  const qc = useQueryClient()
  return useMutation<DNSCredential, Error, CreateDNSCredentialInput>({
    mutationFn: (body) =>
      requestJSON('api/dns-credentials', dnsCredentialSchema, {
        method: 'POST',
        body,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: certKeys.dns })
    },
  })
}

export interface UpdateDNSCredentialInput {
  id: number
  name?: string
  token?: string
  zone_hint?: string
}

export function useUpdateDNSCredential() {
  const qc = useQueryClient()
  return useMutation<DNSCredential, Error, UpdateDNSCredentialInput>({
    mutationFn: ({ id, ...body }) =>
      requestJSON(`api/dns-credentials/${id}`, dnsCredentialSchema, {
        method: 'PUT',
        body,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: certKeys.dns })
    },
  })
}

export function useDeleteDNSCredential() {
  const qc = useQueryClient()
  return useMutation<{ ok: boolean }, Error, number>({
    mutationFn: (id) =>
      requestJSON(`api/dns-credentials/${id}`, okResponseSchema, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: certKeys.dns })
    },
  })
}

export function useVerifyDNSCredential() {
  return useMutation<VerifyDNSCredentialResponse, Error, number>({
    mutationFn: (id) =>
      requestJSON(`api/dns-credentials/${id}/verify`, verifyDNSCredentialResponseSchema, {
        method: 'POST',
        body: {},
      }),
  })
}

// ---------- ACME Settings ----------

export function useACMESettings(options?: { enabled?: boolean }) {
  return useQuery<ACMEConfig>({
    queryKey: certKeys.acme,
    queryFn: () => requestJSON('api/acme-settings', acmeConfigSchema),
    enabled: options?.enabled,
  })
}

export function useUpdateACMESettings() {
  const qc = useQueryClient()
  return useMutation<ACMEConfig, Error, ACMEConfig>({
    mutationFn: (body) =>
      requestJSON('api/acme-settings', acmeConfigSchema, {
        method: 'PUT',
        body,
      }),
    onSuccess: (saved) => {
      qc.setQueryData(certKeys.acme, saved)
    },
  })
}
