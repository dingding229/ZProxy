import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ApiError, apiURL, notifyUnauthorized, requestJSON } from '@/api/http'
import { okResponseSchema, type OkResponse } from '@/api/types'
import {
  backupStatusSchema,
  createBackupResponseSchema,
  listRemoteBackupsResponseSchema,
  restoreBackupResponseSchema,
  testBackupRemoteResponseSchema,
  updateBackupRemoteSettingsResponseSchema,
  updateBackupSettingsResponseSchema,
  uploadBackupRemoteResponseSchema,
  type BackupRemoteSettings,
  type BackupSettings,
  type BackupStatus,
  type CreateBackupResponse,
  type ListRemoteBackupsResponse,
  type RestoreBackupResponse,
  type TestBackupRemoteResponse,
  type UpdateBackupRemoteSettingsResponse,
  type UpdateBackupSettingsResponse,
  type UploadBackupRemoteResponse,
} from '@/api/types/backup'

export * from '@/api/types/backup'

export const backupKeys = {
  all: ['backups'] as const,
  remoteFiles: ['backups', 'remote-files'] as const,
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
  signal?: AbortSignal,
): Promise<RestoreBackupResponse> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new ApiError(0, 'aborted', '上传已取消'))
      return
    }

    const xhr = new XMLHttpRequest()
    xhr.open('POST', apiURL('api/backups/restore'), true)
    xhr.withCredentials = true
    xhr.setRequestHeader('X-ZProxy-Request', '1')

    let uploadFinished = false
    const onSignalAbort = () => {
      // 上传完成后服务端已开始恢复，此时不再中止 XHR，避免误报「上传已取消」
      if (!uploadFinished) {
        xhr.abort()
      }
    }
    const cleanup = () => {
      signal?.removeEventListener('abort', onSignalAbort)
    }
    signal?.addEventListener('abort', onSignalAbort, { once: true })

    xhr.upload.onprogress = (evt) => {
      if (evt.lengthComputable && evt.total > 0) {
        const pct = Math.min(99, Math.round((evt.loaded / evt.total) * 100))
        onProgress?.(pct)
      }
    }

    xhr.upload.onload = () => {
      uploadFinished = true
      onProgress?.(100)
    }

    xhr.onerror = () => {
      cleanup()
      reject(new ApiError(0, 'network_error', '网络错误，上传失败'))
    }

    xhr.onabort = () => {
      cleanup()
      reject(new ApiError(0, 'aborted', '上传已取消'))
    }

    xhr.ontimeout = () => {
      cleanup()
      reject(new ApiError(0, 'timeout', '上传超时，请稍后重试'))
    }

    xhr.onload = () => {
      cleanup()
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
            ? (parsed as { error?: { code?: string; message?: string; request_id?: string } }).error
            : undefined
        const code = errObj?.code ?? 'http_error'
        const reqId = errObj?.request_id || xhr.getResponseHeader('X-Request-Id') || undefined
        if (xhr.status === 401 && code === 'unauthorized') {
          notifyUnauthorized()
        }
        reject(
          new ApiError(
            xhr.status,
            code,
            errObj?.message ?? (xhr.statusText || `HTTP ${xhr.status}`),
            parsed,
            reqId,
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
    if (err.code === 'invalid_password') {
      return '当前管理员密码不正确'
    }
    if (err.status === 403) {
      return err.message || '没有权限执行此操作或请求被安全策略拦截'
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

// ---------- Remote Backup API (BKR1) ----------

export function updateBackupRemoteSettings(
  req: Partial<BackupRemoteSettings>,
): Promise<UpdateBackupRemoteSettingsResponse> {
  return requestJSON('api/backups/remote/settings', updateBackupRemoteSettingsResponseSchema, {
    method: 'PUT',
    body: req,
  })
}

export function testBackupRemote(
  req?: Partial<BackupRemoteSettings>,
): Promise<TestBackupRemoteResponse> {
  return requestJSON('api/backups/remote/test', testBackupRemoteResponseSchema, {
    method: 'POST',
    body: req ?? {},
  })
}

export function listRemoteBackups(): Promise<ListRemoteBackupsResponse> {
  return requestJSON('api/backups/remote/files', listRemoteBackupsResponseSchema)
}

export function uploadBackupToRemote(name: string): Promise<UploadBackupRemoteResponse> {
  return requestJSON('api/backups/remote/upload', uploadBackupRemoteResponseSchema, {
    method: 'POST',
    body: { name },
  })
}

export function restoreFromRemoteBackup(
  name: string,
  password: string,
  code?: string,
  passphrase?: string,
): Promise<RestoreBackupResponse> {
  const body: Record<string, string> = { name, password }
  const trimmedCode = code?.trim()
  if (trimmedCode) body.code = trimmedCode
  if (passphrase) body.passphrase = passphrase
  return requestJSON('api/backups/remote/restore', restoreBackupResponseSchema, {
    method: 'POST',
    body,
    skipAuthRedirect: true,
  })
}

export function useUpdateBackupRemoteSettings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (req: Partial<BackupRemoteSettings>) => updateBackupRemoteSettings(req),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: backupKeys.all })
      void qc.invalidateQueries({ queryKey: backupKeys.remoteFiles })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useTestBackupRemote() {
  return useMutation({
    mutationFn: (req?: Partial<BackupRemoteSettings>) => testBackupRemote(req),
  })
}

export function useRemoteBackups(enabled: boolean) {
  return useQuery({
    queryKey: backupKeys.remoteFiles,
    queryFn: listRemoteBackups,
    enabled,
    retry: false,
  })
}

export function useUploadBackupToRemote() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (name: string) => uploadBackupToRemote(name),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: backupKeys.all })
      void qc.invalidateQueries({ queryKey: backupKeys.remoteFiles })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}
