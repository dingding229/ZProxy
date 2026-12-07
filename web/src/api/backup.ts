import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { ApiError, apiURL, requestJSON } from '@/api/http'
import { okResponseSchema, type OkResponse } from '@/api/types'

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

export const backupKeys = {
  all: ['backups'] as const,
}

export function getBackupDownloadURL(name: string): string {
  return apiURL(`api/backups/${encodeURIComponent(name)}/download`)
}

export function listBackups(): Promise<BackupStatus> {
  return requestJSON('api/backups', backupStatusSchema)
}

export function updateBackupSettings(
  req: Partial<BackupSettings>,
): Promise<UpdateBackupSettingsResponse> {
  return requestJSON('api/backups/settings', updateBackupSettingsResponseSchema, {
    method: 'PUT',
    body: req,
  })
}

export function createManualBackup(): Promise<CreateBackupResponse> {
  return requestJSON('api/backups', createBackupResponseSchema, {
    method: 'POST',
    body: {},
  })
}

export function deleteBackupFile(name: string): Promise<OkResponse> {
  return requestJSON(`api/backups/${encodeURIComponent(name)}`, okResponseSchema, {
    method: 'DELETE',
    body: {},
  })
}

export function restoreFromServerBackup(
  name: string,
  password: string,
  code?: string,
): Promise<RestoreBackupResponse> {
  const trimmedCode = code?.trim()
  return requestJSON('api/backups/restore', restoreBackupResponseSchema, {
    method: 'POST',
    body: trimmedCode ? { name, password, code: trimmedCode } : { name, password },
    skipAuthRedirect: true,
  })
}

/**
 * 通过 multipart/form-data 上传本地 .db.gz / .db 文件并恢复，支持上传进度回调（0–100）。
 * 注意：password 与 code 必须在 file 之前 append，后端在读取 file 流前先校验身份。
 */
export function restoreFromUploadedBackup(
  file: File,
  password: string,
  code?: string,
  onProgress?: (percent: number) => void,
): Promise<RestoreBackupResponse> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('POST', apiURL('api/backups/restore'), true)
    xhr.withCredentials = true
    xhr.setRequestHeader('X-ZProxy-Request', '1')

    xhr.upload.onprogress = (evt) => {
      if (evt.lengthComputable && evt.total > 0) {
        const pct = Math.min(100, Math.round((evt.loaded / evt.total) * 100))
        onProgress?.(pct)
      }
    }

    xhr.onerror = () => {
      reject(new ApiError(0, 'network_error', '网络错误，上传失败'))
    }

    xhr.onload = () => {
      let parsed: unknown = null
      if (xhr.responseText) {
        try {
          parsed = JSON.parse(xhr.responseText)
        } catch {
          parsed = null
        }
      }
      if (xhr.status < 200 || xhr.status >= 300) {
        const errObj =
          parsed && typeof parsed === 'object' && 'error' in parsed
            ? (parsed as { error?: { code?: string; message?: string } }).error
            : undefined
        reject(
          new ApiError(
            xhr.status,
            errObj?.code ?? 'http_error',
            errObj?.message ?? (xhr.statusText || `HTTP ${xhr.status}`),
          ),
        )
        return
      }
      try {
        resolve(restoreBackupResponseSchema.parse(parsed))
      } catch (e) {
        reject(e)
      }
    }

    const form = new FormData()
    form.append('password', password)
    const trimmedCode = code?.trim()
    if (trimmedCode) {
      form.append('code', trimmedCode)
    }
    form.append('file', file)
    xhr.send(form)
  })
}

/** 将后端备份/恢复错误统一翻译为清晰中文提示 */
export function formatBackupApiError(err: unknown, fallback: string): string {
  if (err instanceof ApiError) {
    if (err.code === 'account_locked') {
      return '账号已临时锁定，请稍后再试'
    }
    if (err.code === 'rate_limited' || err.status === 429) {
      return '操作过于频繁，请稍后再试'
    }
    if (err.code === 'password_too_long') {
      return '密码长度超过限制'
    }
    if (err.code === 'invalid_totp') {
      return '两步验证码或恢复码不正确'
    }
    if (err.status === 409 || err.code === 'backup_busy') {
      return '已有备份或恢复任务正在进行，请稍后再试'
    }
    if (err.status === 403 || err.code === 'invalid_password') {
      return '当前管理员密码不正确'
    }
    if (err.status === 413 || err.code === 'payload_too_large') {
      return '上传的备份文件超过 512 MiB 上限'
    }
    if (err.status === 400 || err.code === 'invalid_backup' || err.code === 'bad_request') {
      return `校验失败：${err.message}`
    }
    return err.message || fallback
  }
  return err instanceof Error ? err.message : fallback
}

// ---------- TanStack Query Hooks ----------

export function useBackups() {
  return useQuery({
    queryKey: backupKeys.all,
    queryFn: listBackups,
    refetchInterval: 30_000,
  })
}

export function useUpdateBackupSettings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: Partial<BackupSettings>) => updateBackupSettings(req),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: backupKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useCreateBackup() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: createManualBackup,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: backupKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useDeleteBackup() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (name: string) => deleteBackupFile(name),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: backupKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}
