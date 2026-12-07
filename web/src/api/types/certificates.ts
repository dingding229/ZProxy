import { z } from 'zod'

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
