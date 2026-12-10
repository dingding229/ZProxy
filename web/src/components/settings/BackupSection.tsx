import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useNavigate } from '@tanstack/react-router'
import { useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  CloudUpload,
  Download,
  RotateCcw,
  Trash2,
  Upload,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  formatBackupApiError,
  getBackupDownloadURL,
  restoreFromRemoteBackup,
  restoreFromServerBackup,
  restoreFromUploadedBackup,
  useBackups,
  useCreateBackup,
  useDeleteBackup,
  useUpdateBackupSettings,
  useUploadBackupToRemote,
  type BackupFile,
  type RemoteBackupFile,
} from '@/api/backup'
import { BackupRemoteCard } from './BackupRemoteCard'
import { useMe } from '@/api/auth'
import { ApiError } from '@/api/http'
import { fmtBytes, fmtTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Progress } from '@/components/ui/progress'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow, TruncateCell } from '@/components/ui/table'

const MAX_UPLOAD_BYTES = 512 * 1024 * 1024

type RestoreSource =
  | { kind: 'server'; file: BackupFile }
  | { kind: 'upload'; file: File }
  | { kind: 'remote'; file: RemoteBackupFile }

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

  useEffect(() => {
    if (!backupsQ.data) return
    setEnabled(backupsQ.data.settings.enabled)
    setTimeStr(backupsQ.data.settings.time || '04:00')
    setKeepStr(String(backupsQ.data.settings.keep || 7))
  }, [backupsQ.data])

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
        await restoreFromUploadedBackup(
          restoreSource.file,
          restorePassword,
          totpEnabled ? cleanCode : undefined,
          (pct) => {
            setUploadProgress(pct)
          },
        )
      }
      setRestoreSource(null)
      qc.removeQueries({ queryKey: ['auth', 'me'] })
      toast.success('数据库已恢复，所有会话已失效，请重新登录')
      void navigate({ to: '/login', replace: true })
    } catch (err) {
      if (err instanceof ApiError && err.code === 'invalid_totp') {
        setRestoreCodeErr('两步验证码或恢复码不正确')
      } else if (err instanceof ApiError && (err.status === 403 || err.code === 'invalid_password')) {
        setRestorePasswordErr('当前管理员密码不正确')
      } else if (err instanceof ApiError && err.code === 'password_too_long') {
        setRestorePasswordErr('密码长度超过限制')
      } else {
        const msg = formatBackupApiError(err, '恢复数据库失败')
        setRestoreErr(msg)
        toast.error(msg)
      }
    } finally {
      setRestoring(false)
      setUploadProgress(null)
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
            <CardTitle>自动备份与恢复</CardTitle>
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
              type="button"
              size="sm"
              disabled={createBackupMut.isPending || status?.running}
              onClick={() => void handleCreateManual()}
            >
              <Archive />
              {createBackupMut.isPending ? '备份中...' : '立即备份'}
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
                    <button
                      type="button"
                      role="switch"
                      aria-checked={enabled}
                      onClick={() => setEnabled((v) => !v)}
                      className={cn(
                        'relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full transition-colors cursor-pointer',
                        enabled ? 'bg-primary' : 'bg-border-strong',
                      )}
                    >
                      <span
                        className={cn(
                          'inline-block size-4 rounded-full bg-white shadow transition-transform',
                          enabled ? 'translate-x-[19px]' : 'translate-x-[3px]',
                        )}
                      />
                    </button>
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

                  <div className="flex justify-end">
                    <Button type="submit" size="sm" disabled={updateSettingsMut.isPending}>
                      {updateSettingsMut.isPending ? '保存中...' : '保存备份设置'}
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

              {/* Backup Files Table */}
              <div>
                <div className="mb-2 flex items-center justify-between">
                  <h3 className="m-0 text-[13px] font-semibold text-foreground">
                    备份文件列表（{files.length}）
                  </h3>
                  <span className="text-[12px] text-muted-foreground">
                    支持下载归档，或选择任意备份在线恢复
                  </span>
                </div>

                <div className="hidden overflow-hidden rounded-[8px] border border-border md:block">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="w-[32%]">文件名</TableHead>
                        <TableHead className="w-[10%] whitespace-nowrap">类型</TableHead>
                        <TableHead className="w-[12%] whitespace-nowrap text-right">大小</TableHead>
                        <TableHead className="w-[22%] whitespace-nowrap">创建时间</TableHead>
                        <TableHead className="w-[24%] whitespace-nowrap text-right">操作</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {files.length === 0 ? (
                        <TableRow>
                          <TableCell colSpan={5} className="py-8 text-center text-muted-foreground">
                            暂无备份文件，可点击上方「立即备份」生成第一份快照
                          </TableCell>
                        </TableRow>
                      ) : (
                        files.map((f) => (
                          <TableRow key={f.name}>
                            <TableCell className="tabular-mono font-medium">
                              <TruncateCell text={f.name} />
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              <Badge variant={f.type === 'auto' ? 'info' : 'default'}>
                                {f.type === 'auto' ? '自动' : '手动'}
                              </Badge>
                            </TableCell>
                            <TableCell className="tabular-mono whitespace-nowrap text-right">
                              {fmtBytes(f.size)}
                            </TableCell>
                            <TableCell className="tabular-mono whitespace-nowrap text-muted-foreground">
                              {fmtTime(f.created_at, 'full')}
                            </TableCell>
                            <TableCell className="whitespace-nowrap text-right">
                              <div className="inline-flex items-center gap-1.5">
                                <a
                                  href={getBackupDownloadURL(f.name)}
                                  download={f.name}
                                  className="inline-flex h-[26px] items-center gap-1 rounded-[6px] border border-border-strong bg-card px-2 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
                                >
                                  <Download className="size-3" />
                                  下载
                                </a>
                                {status?.remote_settings?.endpoint && (
                                  <Button
                                    type="button"
                                    variant="outline"
                                    size="xs"
                                    disabled={uploadRemoteMut.isPending || status?.remote_uploading}
                                    onClick={() => void handleUploadLocalToRemote(f.name)}
                                  >
                                    <CloudUpload className="size-3" />
                                    上传远程
                                  </Button>
                                )}
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="xs"
                                  disabled={status?.running}
                                  onClick={() => openRestoreDialog({ kind: 'server', file: f })}
                                >
                                  <RotateCcw className="size-3" />
                                  恢复
                                </Button>
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="icon-sm"
                                  aria-label="删除备份"
                                  className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                                  onClick={() => setDeleteTarget(f)}
                                >
                                  <Trash2 className="size-3.5" />
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        ))
                      )}
                    </TableBody>
                  </Table>
                </div>

                {/* Mobile Cards */}
                <div className="flex flex-col gap-2 md:hidden">
                  {files.length === 0 ? (
                    <div className="rounded-[8px] border border-border py-6 text-center text-[13px] text-muted-foreground">
                      暂无备份文件
                    </div>
                  ) : (
                    files.map((f) => (
                      <div
                        key={f.name}
                        className="flex flex-col gap-2 rounded-[8px] border border-border bg-card p-3"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="tabular-mono truncate text-[12px] font-semibold">
                            {f.name}
                          </span>
                          <Badge variant={f.type === 'auto' ? 'info' : 'default'}>
                            {f.type === 'auto' ? '自动' : '手动'}
                          </Badge>
                        </div>
                        <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                          <span>{fmtBytes(f.size)}</span>
                          <span>{fmtTime(f.created_at, 'full')}</span>
                        </div>
                        <div className="flex items-center justify-end gap-1.5 border-t border-border pt-2">
                          <a
                            href={getBackupDownloadURL(f.name)}
                            download={f.name}
                            className="inline-flex h-[26px] items-center gap-1 rounded-[6px] border border-border-strong bg-card px-2 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
                          >
                            <Download className="size-3" />
                            下载
                          </a>
                          <Button
                            type="button"
                            variant="outline"
                            size="xs"
                            disabled={status?.running}
                            onClick={() => openRestoreDialog({ kind: 'server', file: f })}
                          >
                            恢复
                          </Button>
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            className="text-destructive"
                            onClick={() => setDeleteTarget(f)}
                          >
                            删除
                          </Button>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <BackupRemoteCard
        settings={status?.remote_settings}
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

      {/* Restore Confirm Dialog */}
      <Dialog
        open={Boolean(restoreSource)}
        onOpenChange={(v) => {
          if (!v && !restoring) setRestoreSource(null)
        }}
        title="确认恢复数据库"
        description={
          restoreSource?.kind === 'server'
            ? `将从服务器本地备份「${restoreSource.file.name}」恢复`
            : restoreSource?.kind === 'remote'
              ? `将从远程加密备份「${restoreSource.file.name}」下载解密并恢复`
              : restoreSource?.kind === 'upload'
                ? `将上传本地文件「${restoreSource.file.name}」（${fmtBytes(restoreSource.file.size)}）并恢复`
                : undefined
        }
        footer={
          <>
            <Button
              type="button"
              variant="outline"
              disabled={restoring}
              onClick={() => setRestoreSource(null)}
            >
              取消
            </Button>
            <Button
              type="submit"
              form="backup-restore-form"
              variant="destructive"
              disabled={restoring}
            >
              {restoring ? '恢复中...' : '确认恢复数据库'}
            </Button>
          </>
        }
      >
        <form id="backup-restore-form" onSubmit={handleConfirmRestore} className="flex flex-col gap-4">
          <div className="flex items-start gap-2.5 rounded-[8px] border border-warning/40 bg-warning-soft px-3 py-2.5 text-[12px] leading-relaxed text-foreground">
            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
            <div>
              <strong>高风险操作提示：</strong>
              恢复后<strong>所有登录会话将立即失效、需要重新登录，且所有在线节点会断开重连</strong>并重新下发配置。主控在替换前会自动保存一份恢复前备份（pre-restore）。
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="restore-pwd">请输入当前管理员密码确认</Label>
            <Input
              id="restore-pwd"
              type="password"
              autoComplete="current-password"
              disabled={restoring}
              value={restorePassword}
              onChange={(e) => {
                setRestorePassword(e.target.value)
                if (restorePasswordErr) setRestorePasswordErr('')
              }}
              placeholder="输入当前管理员密码"
            />
            {restorePasswordErr && (
              <p className="m-0 text-[12px] text-destructive">{restorePasswordErr}</p>
            )}
          </div>

          {totpEnabled && (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="restore-totp-code">两步验证码（或恢复码）</Label>
              <Input
                id="restore-totp-code"
                className="tabular-mono"
                autoComplete="one-time-code"
                disabled={restoring}
                value={restoreCode}
                onChange={(e) => {
                  setRestoreCode(e.target.value)
                  if (restoreCodeErr) setRestoreCodeErr('')
                }}
                placeholder="请输入 6 位动态验证码或恢复码"
              />
              {restoreCodeErr && (
                <p className="m-0 text-[12px] text-destructive">{restoreCodeErr}</p>
              )}
            </div>
          )}

          {restoreSource?.kind === 'remote' && (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="restore-passphrase">远程备份解密口令（可选，留空使用已保存口令）</Label>
              <Input
                id="restore-passphrase"
                type="password"
                autoComplete="off"
                disabled={restoring}
                value={restorePassphrase}
                onChange={(e) => setRestorePassphrase(e.target.value)}
                placeholder="留空则使用当前配置的加密口令"
              />
            </div>
          )}

          {uploadProgress !== null && (
            <div className="flex flex-col gap-1.5">
              <div className="flex items-center justify-between text-[12px] text-muted-foreground">
                <span>{uploadProgress < 100 ? '正在上传备份文件...' : '上传完成，正在校验并恢复数据库...'}</span>
                <span className="tabular-mono">{uploadProgress}%</span>
              </div>
              <Progress value={uploadProgress} />
            </div>
          )}

          {restoreErr && (
            <div className="rounded-[8px] border border-destructive/35 bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
              {restoreErr}
            </div>
          )}
        </form>
      </Dialog>
    </div>
  )
}
