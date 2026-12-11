import { z } from 'zod'

// ==================== Backup（internal/master/server/backup.go） ====================

export const backupFileSchema = z.object({
  name: z.string(),
  size: z.number().int(),
  created_at: z.number().int(),
  type: z.enum(['auto', 'manual']),
})
export type BackupFile = z.infer<typeof backupFileSchema>

export const backupSettingsSchema = z.object({
  enabled: z.boolean(),
  time: z.string(),
  keep: z.number().int(),
})
export type BackupSettings = z.infer<typeof backupSettingsSchema>

export const backupLastResultSchema = z.object({
  time: z.number().int(),
  success: z.boolean(),
  file: z.string().optional().default(''),
  size: z.number().int().optional().default(0),
  error: z.string().optional().default(''),
  last_success_at: z.number().int().optional().default(0),
})
export type BackupLastResult = z.infer<typeof backupLastResultSchema>

export const backupRemoteSettingsSchema = z.object({
  enabled: z.boolean().default(false),
  type: z.enum(['s3', 'webdav']).default('s3'),
  endpoint: z.string().default(''),
  region: z.string().default('us-east-1'),
  bucket: z.string().default(''),
  path: z.string().default(''),
  path_style: z.boolean().default(true),
  access_key: z.string().default(''),
  secret_key: z.string().default(''),
  passphrase: z.string().default(''),
  keep: z.number().int().default(14),
  allow_private_ip: z.boolean().optional().default(false),
})
export type BackupRemoteSettings = z.infer<typeof backupRemoteSettingsSchema>

export const backupRemoteUploadResultSchema = z.object({
  time: z.number().int(),
  success: z.boolean(),
  file: z.string().optional().default(''),
  remote_name: z.string().optional().default(''),
  size: z.number().int().optional().default(0),
  error: z.string().optional().default(''),
  last_success_at: z.number().int().optional().default(0),
})
export type BackupRemoteUploadResult = z.infer<typeof backupRemoteUploadResultSchema>

export const remoteBackupFileSchema = z.object({
  name: z.string(),
  size: z.number().int(),
  updated_at: z.number().int(),
  type: z.enum(['auto', 'manual']),
})
export type RemoteBackupFile = z.infer<typeof remoteBackupFileSchema>

export const backupStatusSchema = z.object({
  files: z
    .array(backupFileSchema)
    .nullish()
    .transform((v) => v ?? []),
  settings: backupSettingsSchema,
  last_result: backupLastResultSchema.nullish().transform((v) => v ?? null),
  next_scheduled_at: z.number().int().default(0),
  running: z.boolean().default(false),
  timezone: z.string().default(''),
  remote_settings: backupRemoteSettingsSchema.optional(),
  last_remote_upload: backupRemoteUploadResultSchema.nullish().transform((v) => v ?? null),
  remote_uploading: z.boolean().optional().default(false),
})
export type BackupStatus = z.infer<typeof backupStatusSchema>

export const updateBackupRemoteSettingsResponseSchema = z.object({
  remote_settings: backupRemoteSettingsSchema,
})
export type UpdateBackupRemoteSettingsResponse = z.infer<typeof updateBackupRemoteSettingsResponseSchema>

export const testBackupRemoteResponseSchema = z.object({
  ok: z.boolean(),
  latency_ms: z.number().int().default(0),
})
export type TestBackupRemoteResponse = z.infer<typeof testBackupRemoteResponseSchema>

export const listRemoteBackupsResponseSchema = z.object({
  files: z
    .array(remoteBackupFileSchema)
    .nullish()
    .transform((v) => v ?? []),
})
export type ListRemoteBackupsResponse = z.infer<typeof listRemoteBackupsResponseSchema>

export const uploadBackupRemoteResponseSchema = z.object({
  ok: z.boolean(),
  result: backupRemoteUploadResultSchema,
})
export type UploadBackupRemoteResponse = z.infer<typeof uploadBackupRemoteResponseSchema>

export const updateBackupSettingsResponseSchema = z.object({
  settings: backupSettingsSchema,
  next_scheduled_at: z.number().int().default(0),
  timezone: z.string().default(''),
})
export type UpdateBackupSettingsResponse = z.infer<typeof updateBackupSettingsResponseSchema>

export const createBackupResponseSchema = z.object({
  file: backupFileSchema,
})
export type CreateBackupResponse = z.infer<typeof createBackupResponseSchema>

export const restoreBackupResponseSchema = z.object({
  ok: z.boolean(),
  pre_restore_backup: z.string().optional().default(''),
  relogin_required: z.boolean().optional().default(true),
})
export type RestoreBackupResponse = z.infer<typeof restoreBackupResponseSchema>
