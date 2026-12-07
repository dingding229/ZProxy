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
})
export type BackupStatus = z.infer<typeof backupStatusSchema>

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
