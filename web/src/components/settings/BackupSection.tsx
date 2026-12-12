import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { useNavigate } from '@tanstack/react-router'
import { useQueryClient } from '@tanstack/react-query'
import {
  Archive,
  CheckCircle2,
  Upload,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  formatBackupApiError,
  restoreFromRemoteBackup,
  restoreFromServerBackup,
  restoreFromUploadedBackup,
  useBackups,
  useCreateBackup,
  useDeleteBackup,
  useUpdateBackupSettings,
  useUploadBackupToRemote,
  type BackupFile,
} from '@/api/backup'
import { BackupRemoteCard } from './BackupRemoteCard'
import { BackupFilesTable, BackupRestoreDialog, type RestoreSource } from './BackupListPanel'
import { useMe } from '@/api/auth'
import { ApiError } from '@/api/http'
import { fmtBytes, fmtTime } from '@/lib/format'
import { bypassUnsavedGuard, useUnsavedGuard } from '@/lib/useDirtyForm'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'

const MAX_UPLOAD_BYTES = 512 * 1024 * 1024

export function BackupSection() {
  const navigate = useNavigate()
  const qc = useQueryClient()
  const fileInputRef = useRef<HTMLInputElement>(null)

  const meQ = useMe(true)
  const totpEnabled = Boolean(meQ.data?.totp_enabled)
  const backupsQ = useBackups()
  const updateSettingsMut = useUpdateBackupSettings()
  const createBackupMut = useCreateBackup()
  const deleteBackupMut = useDeleteBackup()
  const uploadRemoteMut = useUploadBackupToRemote()

  const [enabled, setEnabled] = useState(true)
  const [timeStr, setTimeStr] = useState('04:00')
  const [keepStr, setKeepStr] = useState('7')
  const [settingsErr, setSettingsErr] = useState('')

  const [deleteTarget, setDeleteTarget] = useState<BackupFile | null>(null)
  const [restoreSource, setRestoreSource] = useState<RestoreSource | null>(null)
  const [restorePassword, setRestorePassword] = useState('')
  const [restorePasswordErr, setRestorePasswordErr] = useState('')
  const [restoreCode, setRestoreCode] = useState('')
  const [restoreCodeErr, setRestoreCodeErr] = useState('')
  const [restorePassphrase, setRestorePassphrase] = useState('')
  const [restoreErr, setRestoreErr] = useState('')
  const [restoring, setRestoring] = useState(false)
  const [uploadProgress, setUploadProgress] = useState<number | null>(null)

  const serverSnap = useMemo(() => {
    if (!backupsQ.data) return null
    return {
      enabled: backupsQ.data.settings.enabled,
      timeStr: backupsQ.data.settings.time || '04:00',
      keepStr: String(backupsQ.data.settings.keep || 7),
    }
  }, [backupsQ.data])

  const isDirty = Boolean(
    serverSnap &&
      (enabled !== serverSnap.enabled ||
        timeStr !== serverSnap.timeStr ||
        keepStr !== serverSnap.keepStr),
  )

  const initializedRef = useRef(false)
  const dirtyRef = useRef(false)
  const mountedRef = useRef(true)
  const uploadAbortRef = useRef<AbortController | null>(null)
  dirtyRef.current = isDirty
  useUnsavedGuard(isDirty)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      uploadAbortRef.current?.abort()
      uploadAbortRef.current = null
    }
  }, [])

  const syncFromServer = useCallback((s: NonNullable<typeof serverSnap>) => {
    setEnabled(s.enabled)
    setTimeStr(s.timeStr)
    setKeepStr(s.keepStr)
    setSettingsErr('')
  }, [])

  useEffect(() => {
    if (!serverSnap) return
    if (!initializedRef.current || !dirtyRef.current) {
      initializedRef.current = true
      syncFromServer(serverSnap)
    }
  }, [serverSnap, syncFromServer])

  const handleSaveSettings = async (e: FormEvent) => {
    e.preventDefault()
    const trimmedTime = timeStr.trim()
    if (!/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(trimmedTime)) {
      setSettingsErr('每日时间格式须为 24 小时制 HH:MM（例如 04:00）')
      return
    }
    const keepNum = Number(keepStr)
    if (!Number.isInteger(keepNum) || keepNum < 1 || keepNum > 90) {
      setSettingsErr('保留份数须为 1–90 的整数')
      return
    }
    setSettingsErr('')
    try {
      await updateSettingsMut.mutateAsync({
        enabled,
        time: trimmedTime,
        keep: keepNum,
      })
      setTimeStr(trimmedTime)
      setKeepStr(String(keepNum))
      toast.success('自动备份设置已保存')
    } catch (err) {
      const msg = formatBackupApiError(err, '保存备份设置失败')
      setSettingsErr(msg)
      toast.error(msg)
    }
  }

  const handleCreateManual = async () => {
    try {
      const res = await createBackupMut.mutateAsync()
      toast.success(`备份已创建：${res.file.name}（${fmtBytes(res.file.size)}）`)
    } catch (err) {
      toast.error(formatBackupApiError(err, '创建备份失败'))
    }
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    try {
      await deleteBackupMut.mutateAsync(deleteTarget.name)
      toast.success(`已删除备份文件 ${deleteTarget.name}`)
      setDeleteTarget(null)
    } catch (err) {
      toast.error(formatBackupApiError(err, '删除备份失败'))
    }
  }

  const openRestoreDialog = (source: RestoreSource) => {
    setRestoreSource(source)
    setRestorePassword('')
    setRestorePasswordErr('')
    setRestoreCode('')
    setRestoreCodeErr('')
    setRestorePassphrase('')
    setRestoreErr('')
    setUploadProgress(null)
  }

  const handleUploadLocalToRemote = async (name: string) => {
    try {
      const res = await uploadRemoteMut.mutateAsync(name)
      toast.success(`已加密上传至远程：${res.result.remote_name || name}`)
    } catch (err) {
      toast.error(formatBackupApiError(err, '上传至远程存储失败'))
    }
  }

  const handlePickUploadFile = (file: File | undefined) => {
    if (!file) return
    const lower = file.name.toLowerCase()
    if (!lower.endsWith('.db.gz') && !lower.endsWith('.db')) {
      toast.error('仅支持上传 .db.gz 或 .db 格式的数据库备份文件')
      return
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      toast.error('上传的备份文件超过 512 MiB 上限')
      return
    }
    openRestoreDialog({ kind: 'upload', file })
  }

  const handleConfirmRestore = async (e: FormEvent) => {
    e.preventDefault()
    if (!restoreSource) return
    let valid = true
    if (!restorePassword) {
      setRestorePasswordErr('请输入当前管理员密码以确认恢复')
      valid = false
    } else {
      setRestorePasswordErr('')
    }
    const cleanCode = restoreCode.trim()
    if (totpEnabled && !cleanCode) {
      setRestoreCodeErr('已启用两步验证，请输入 6 位动态验证码或恢复码')
      valid = false
    } else {
      setRestoreCodeErr('')
    }
    if (!valid) return

    setRestoreErr('')
    setRestoring(true)
    setUploadProgress(restoreSource.kind === 'upload' ? 0 : null)

    try {
      if (restoreSource.kind === 'server') {
        await restoreFromServerBackup(
          restoreSource.file.name,
          restorePassword,
          totpEnabled ? cleanCode : undefined,
        )
      } else if (restoreSource.kind === 'remote') {
        await restoreFromRemoteBackup(
          restoreSource.file.name,
          restorePassword,
          totpEnabled ? cleanCode : undefined,
          restorePassphrase || undefined,
        )
      } else {
        const ac = new AbortController()
        uploadAbortRef.current = ac
        await restoreFromUploadedBackup(
          restoreSource.file,
          restorePassword,
          totpEnabled ? cleanCode : undefined,
          (pct) => {
            if (mountedRef.current) setUploadProgress(pct)
          },
          ac.signal,
        )
      }
      if (!mountedRef.current) return
      setRestoreSource(null)
      qc.removeQueries({ queryKey: ['auth', 'me'] })
      toast.success('数据库已恢复，所有会话已失效，请重新登录')
      bypassUnsavedGuard()
      void navigate({ to: '/login', replace: true })
    } catch (err) {
      if (!mountedRef.current) return
      if (err instanceof ApiError && err.code === 'aborted') {
        toast.info('已取消上传备份文件')
      } else if (err instanceof ApiError && err.code === 'invalid_totp') {
        setRestoreCodeErr('两步验证码或恢复码不正确')
      } else if (err instanceof ApiError && err.code === 'invalid_password') {
        setRestorePasswordErr('当前管理员密码不正确')
      } else if (err instanceof ApiError && err.code === 'password_too_long') {
        setRestorePasswordErr('密码长度超过限制')
      } else {
        const msg = formatBackupApiError(err, '恢复数据库失败')
        setRestoreErr(msg)
        toast.error(msg)
      }
    } finally {
      uploadAbortRef.current = null
      if (mountedRef.current) {
        setRestoring(false)
        setUploadProgress(null)
      }
    }
  }

  const status = backupsQ.data
  const files = status?.files ?? []
  const lastResult = status?.last_result ?? null

  return (
    <div className="flex flex-col gap-5">
      <Card>
        <CardHeader>
          <div>
            <CardTitle className="flex flex-wrap items-center gap-2">
              <span>自动备份与恢复</span>
              {isDirty && <Badge variant="warning">有未保存修改</Badge>}
            </CardTitle>
            <CardDescription>
              使用 SQLite 在线快照（VACUUM INTO + gzip）备份数据库，手动备份不计入自动保留份数
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={fileInputRef}
              type="file"
              accept=".gz,.db"
              className="hidden"
              onChange={(e) => {
                handlePickUploadFile(e.target.files?.[0])
                e.target.value = ''
              }}
            />
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={status?.running}
              onClick={() => fileInputRef.current?.click()}
            >
              <Upload />
              上传文件恢复
            </Button>
            <Button
              variant="default"
              type="button"
              size="sm"
              disabled={createBackupMut.isPending || status?.running}
              onClick={() => void handleCreateManual()}
            >
              <Archive />
              {createBackupMut.isPending ? '备份中…' : '立即备份'}
            </Button>
          </div>
        </CardHeader>

        <CardContent className="flex flex-col gap-5">
          {backupsQ.isLoading ? (
            <div className="flex flex-col gap-3">
              <Skeleton className="h-20 w-full" />
              <Skeleton className="h-32 w-full" />
            </div>
          ) : backupsQ.isError ? (
            <ErrorState
              title="无法加载备份状态"
              message={formatBackupApiError(backupsQ.error, '请检查主控服务状态')}
              onRetry={() => void backupsQ.refetch()}
            />
          ) : (
            <>
              {status?.running && (
                <div className="flex items-center gap-2 rounded-[8px] border border-primary/30 bg-primary-soft px-3 py-2 text-[12px] text-primary-ink">
                  <StatusDot variant="warning" />
                  <span>当前有备份或恢复任务正在进行，请稍候…</span>
                </div>
              )}

              {/* Settings + Status Summary */}
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.2fr_1fr]">
                <form
                  onSubmit={handleSaveSettings}
                  className="flex flex-col gap-3.5 rounded-[10px] border border-border bg-muted/40 p-4"
                  noValidate
                >
                  <div className="flex items-center justify-between gap-3">
                    <div>
                      <div className="text-[13px] font-semibold text-foreground">开启每日自动备份</div>
                      <div className="text-[12px] text-muted-foreground">
                        按主控本地时区（{status?.timezone || 'UTC'}）定时生成快照并清理过期自动备份
                      </div>
                    </div>
                    <Switch checked={enabled} onChange={setEnabled} aria-label="开启每日自动备份" />
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="bk-time">每日备份时间（24 小时制）</Label>
                      <Input
                        id="bk-time"
                        type="time"
                        className="tabular-mono"
                        value={timeStr}
                        onChange={(e) => setTimeStr(e.target.value)}
                      />
                    </div>
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="bk-keep">自动备份保留份数（1–90）</Label>
                      <Input
                        id="bk-keep"
                        type="number"
                        min={1}
                        max={90}
                        className="tabular-mono"
                        value={keepStr}
                        onChange={(e) => setKeepStr(e.target.value)}
                      />
                    </div>
                  </div>

                  {settingsErr && <p className="m-0 text-[12px] text-destructive">{settingsErr}</p>}

                  <div className="flex justify-end gap-2">
                    {isDirty && serverSnap && (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={updateSettingsMut.isPending}
                        onClick={() => syncFromServer(serverSnap)}
                      >
                        撤销
                      </Button>
                    )}
                    <Button
                      variant="default"
                      type="submit"
                      size="sm"
                      disabled={!isDirty || updateSettingsMut.isPending}
                    >
                      {updateSettingsMut.isPending ? '保存中…' : '保存'}
                    </Button>
                  </div>
                </form>

                {/* Last result & next schedule */}
                <div className="flex flex-col justify-between gap-3 rounded-[10px] border border-border bg-muted/40 p-4 text-[13px]">
                  <div className="flex flex-col gap-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[12px] font-medium text-muted-foreground">最近一次自动备份</span>
                      {lastResult ? (
                        lastResult.success ? (
                          <Badge variant="success">
                            <CheckCircle2 className="mr-1 size-3" />
                            成功
                          </Badge>
                        ) : (
                          <Badge variant="destructive">失败</Badge>
                        )
                      ) : (
                        <Badge>尚未执行</Badge>
                      )}
                    </div>
                    {lastResult ? (
                      <div className="flex flex-col gap-1 text-[12px]">
                        <div className="tabular-mono text-foreground">
                          {fmtTime(lastResult.time, 'full')}
                        </div>
                        {lastResult.success ? (
                          <div className="tabular-mono truncate text-muted-foreground" title={lastResult.file}>
                            {lastResult.file} · {fmtBytes(lastResult.size)}
                          </div>
                        ) : (
                          <div className="text-destructive break-words">
                            {lastResult.error || '自动备份执行失败'}
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="text-[12px] text-muted-foreground">
                        系统尚未执行过自动备份任务。
                      </div>
                    )}
                  </div>

                  <div className="border-t border-border pt-2.5 flex items-center justify-between gap-2 text-[12px]">
                    <span className="text-muted-foreground">下次计划时间</span>
                    <span className="tabular-mono font-medium text-foreground">
                      {status?.settings.enabled && status.next_scheduled_at > 0
                        ? fmtTime(status.next_scheduled_at, 'full')
                        : '自动备份已关闭'}
                    </span>
                  </div>
                </div>
              </div>

              <BackupFilesTable
                files={files}
                running={Boolean(status?.running)}
                hasRemoteEndpoint={Boolean(status?.remote_settings?.endpoint)}
                remoteUploading={uploadRemoteMut.isPending || Boolean(status?.remote_uploading)}
                onUploadRemote={(name) => void handleUploadLocalToRemote(name)}
                onRestore={(file) => openRestoreDialog({ kind: 'server', file })}
                onDelete={setDeleteTarget}
              />
            </>
          )}
        </CardContent>
      </Card>

      <BackupRemoteCard
        key={status?.remote_settings ? 'ready' : 'loading'}
        settings={status?.remote_settings}
        loading={backupsQ.isLoading && !status}
        lastUpload={status?.last_remote_upload ?? null}
        uploading={Boolean(status?.remote_uploading)}
        running={Boolean(status?.running)}
        onRestoreRemote={(file) => openRestoreDialog({ kind: 'remote', file })}
      />

      {/* Delete Confirm Dialog */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(v) => {
          if (!v) setDeleteTarget(null)
        }}
        title="删除备份文件"
        description={
          deleteTarget
            ? `确定删除备份文件「${deleteTarget.name}」（${fmtBytes(deleteTarget.size)}）吗？此操作不可撤销。`
            : ''
        }
        confirmLabel="确认删除"
        destructive
        loading={deleteBackupMut.isPending}
        onConfirm={() => void handleConfirmDelete()}
      />

      <BackupRestoreDialog
        restoreSource={restoreSource}
        restoring={restoring}
        totpEnabled={totpEnabled}
        restorePassword={restorePassword}
        restorePasswordErr={restorePasswordErr}
        restoreCode={restoreCode}
        restoreCodeErr={restoreCodeErr}
        restorePassphrase={restorePassphrase}
        uploadProgress={uploadProgress}
        restoreErr={restoreErr}
        onClose={() => setRestoreSource(null)}
        onCancelUpload={() => uploadAbortRef.current?.abort()}
        onPasswordChange={(v) => {
          setRestorePassword(v)
          if (restorePasswordErr) setRestorePasswordErr('')
        }}
        onCodeChange={(v) => {
          setRestoreCode(v)
          if (restoreCodeErr) setRestoreCodeErr('')
        }}
        onPassphraseChange={setRestorePassphrase}
        onSubmit={handleConfirmRestore}
      />
    </div>
  )
}
