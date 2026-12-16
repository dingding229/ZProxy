import type { FormEvent } from 'react'
import { AlertTriangle, CloudUpload, Download, RotateCcw, Trash2 } from 'lucide-react'
import { getBackupDownloadURL, type BackupFile, type RemoteBackupFile } from '@/api/backup'
import { fmtBytes, fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Progress } from '@/components/ui/progress'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow, TruncateCell } from '@/components/ui/table'

export type RestoreSource =
  | { kind: 'server'; file: BackupFile }
  | { kind: 'upload'; file: File }
  | { kind: 'remote'; file: RemoteBackupFile }

export function BackupFilesTable({
  files,
  running,
  hasRemoteEndpoint,
  remoteUploading,
  onUploadRemote,
  onRestore,
  onDelete,
}: {
  files: BackupFile[]
  running: boolean
  hasRemoteEndpoint: boolean
  remoteUploading: boolean
  onUploadRemote: (name: string) => void
  onRestore: (file: BackupFile) => void
  onDelete: (file: BackupFile) => void
}) {
  return (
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
                      {hasRemoteEndpoint && (
                        <Button
                          type="button"
                          variant="outline"
                          size="xs"
                          disabled={remoteUploading}
                          onClick={() => onUploadRemote(f.name)}
                        >
                          <CloudUpload className="size-3" />
                          上传远程
                        </Button>
                      )}
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        disabled={running}
                        onClick={() => onRestore(f)}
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
                        onClick={() => onDelete(f)}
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
              <div className="flex flex-wrap items-center justify-end gap-1.5 border-t border-border pt-2">
                <a
                  href={getBackupDownloadURL(f.name)}
                  download={f.name}
                  className="inline-flex h-[26px] items-center gap-1 rounded-[6px] border border-border-strong bg-card px-2 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
                >
                  <Download className="size-3" />
                  下载
                </a>
                {hasRemoteEndpoint && (
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    disabled={remoteUploading}
                    onClick={() => onUploadRemote(f.name)}
                  >
                    <CloudUpload className="size-3" />
                    上传远程
                  </Button>
                )}
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={running}
                  onClick={() => onRestore(f)}
                >
                  恢复
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  className="text-destructive"
                  onClick={() => onDelete(f)}
                >
                  删除
                </Button>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  )
}

export function BackupRestoreDialog({
  restoreSource,
  restoring,
  totpEnabled,
  restorePassword,
  restorePasswordErr,
  restoreCode,
  restoreCodeErr,
  restorePassphrase,
  uploadProgress,
  restoreErr,
  onClose,
  onCancelUpload,
  onPasswordChange,
  onCodeChange,
  onPassphraseChange,
  onSubmit,
}: {
  restoreSource: RestoreSource | null
  restoring: boolean
  totpEnabled: boolean
  restorePassword: string
  restorePasswordErr: string
  restoreCode: string
  restoreCodeErr: string
  restorePassphrase: string
  uploadProgress: number | null
  restoreErr: string
  onClose: () => void
  onCancelUpload?: () => void
  onPasswordChange: (v: string) => void
  onCodeChange: (v: string) => void
  onPassphraseChange: (v: string) => void
  onSubmit: (e: FormEvent) => void
}) {
  const canCancelUpload =
    restoring &&
    restoreSource?.kind === 'upload' &&
    uploadProgress !== null &&
    uploadProgress < 100 &&
    Boolean(onCancelUpload)
  return (
    <Dialog
      open={Boolean(restoreSource)}
      onOpenChange={(v) => {
        if (!v && !restoring) onClose()
      }}
      dirty={Boolean(restorePassword.trim() || restoreCode.trim() || restorePassphrase.trim())}
      closeable={!restoring}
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
      footer={({ requestClose }) => (
        <>
          <Button
            type="button"
            variant="outline"
            disabled={restoring && !canCancelUpload}
            onClick={canCancelUpload ? onCancelUpload : requestClose}
          >
            {canCancelUpload ? '取消上传' : '取消'}
          </Button>
          <Button
            type="submit"
            form="backup-restore-form"
            variant="destructive"
            disabled={restoring}
          >
            {restoring
              ? uploadProgress !== null && uploadProgress < 100
                ? '正在上传备份…'
                : '正在升级数据库结构…'
              : '确认恢复数据库'}
          </Button>
        </>
      )}
    >
      <form id="backup-restore-form" onSubmit={onSubmit} className="flex flex-col gap-4">
        <div className="flex items-start gap-2.5 rounded-[8px] border border-warning/40 bg-warning-soft px-3 py-2.5 text-[12px] leading-relaxed text-foreground">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
          <div>
            <strong>高风险操作提示：</strong>
            恢复后<strong>所有登录会话将立即失效、需要重新登录，且所有在线服务器会断开重连</strong>并重新下发配置。主控在替换前会自动保存一份恢复前备份（pre-restore）。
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
            onChange={(e) => onPasswordChange(e.target.value)}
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
              onChange={(e) => onCodeChange(e.target.value)}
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
              onChange={(e) => onPassphraseChange(e.target.value)}
              placeholder="留空则使用当前配置的加密口令"
            />
          </div>
        )}

        {uploadProgress !== null && (
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between text-[12px] text-muted-foreground">
              <span>{uploadProgress < 100 ? '正在上传备份文件…' : '上传完成，正在恢复并升级数据库结构…'}</span>
              <span className="tabular-mono">{uploadProgress}%</span>
            </div>
            <Progress value={uploadProgress} />
          </div>
        )}

        {restoring && uploadProgress === null && (
          <div className="rounded-[8px] border border-border bg-muted/50 px-3 py-2 text-[12px] text-muted-foreground">
            正在恢复并升级数据库结构，大库可能需要数分钟，请勿关闭页面…
          </div>
        )}

        {restoreErr && (
          <div className="rounded-[8px] border border-destructive/35 bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
            {restoreErr}
          </div>
        )}
      </form>
    </Dialog>
  )
}
