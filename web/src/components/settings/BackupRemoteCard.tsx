import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  CloudUpload,
  Lock,
  RefreshCw,
  RotateCcw,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  formatBackupApiError,
  useRemoteBackups,
  useTestBackupRemote,
  useUpdateBackupRemoteSettings,
  type BackupRemoteSettings,
  type BackupRemoteUploadResult,
  type RemoteBackupFile,
} from '@/api/backup'
import { fmtBytes, fmtTime } from '@/lib/format'
import { useUnsavedGuard } from '@/lib/useDirtyForm'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow, TruncateCell } from '@/components/ui/table'

interface BackupRemoteCardProps {
  settings?: BackupRemoteSettings
  loading?: boolean
  lastUpload: BackupRemoteUploadResult | null
  uploading: boolean
  running: boolean
  onRestoreRemote: (file: RemoteBackupFile) => void
}

export function BackupRemoteCard({
  settings,
  loading = false,
  lastUpload,
  uploading,
  running,
  onRestoreRemote,
}: BackupRemoteCardProps) {
  const updateMut = useUpdateBackupRemoteSettings()
  const testMut = useTestBackupRemote()

  const [enabled, setEnabled] = useState(() => Boolean(settings?.enabled))
  const [type, setType] = useState<'s3' | 'webdav'>(() => (settings?.type === 'webdav' ? 'webdav' : 's3'))
  const [endpoint, setEndpoint] = useState(() => settings?.endpoint || '')
  const [region, setRegion] = useState(() => settings?.region || 'us-east-1')
  const [bucket, setBucket] = useState(() => settings?.bucket || '')
  const [path, setPath] = useState(() => settings?.path || '')
  const [pathStyle, setPathStyle] = useState(() => settings?.path_style ?? true)
  const [accessKey, setAccessKey] = useState(() => settings?.access_key || '')
  const [secretKey, setSecretKey] = useState(() => settings?.secret_key || '')
  const [passphrase, setPassphrase] = useState(() => settings?.passphrase || '')
  const [keepStr, setKeepStr] = useState(() => String(settings?.keep || 14))
  const [allowPrivateIp, setAllowPrivateIp] = useState(() => Boolean(settings?.allow_private_ip))
  const [formErr, setFormErr] = useState('')
  const [testResult, setTestResult] = useState<{ ok: boolean; msg: string } | null>(null)

  const serverSnap = useMemo(() => {
    if (!settings) return null
    return {
      enabled: settings.enabled,
      type: (settings.type === 'webdav' ? 'webdav' : 's3') as 's3' | 'webdav',
      endpoint: settings.endpoint || '',
      region: settings.region || 'us-east-1',
      bucket: settings.bucket || '',
      path: settings.path || '',
      pathStyle: settings.path_style,
      accessKey: settings.access_key || '',
      secretKey: settings.secret_key || '',
      passphrase: settings.passphrase || '',
      keepStr: String(settings.keep || 14),
      allowPrivateIp: Boolean(settings.allow_private_ip),
    }
  }, [settings])

  const isDirty = Boolean(
    serverSnap &&
      (enabled !== serverSnap.enabled ||
        type !== serverSnap.type ||
        endpoint !== serverSnap.endpoint ||
        region !== serverSnap.region ||
        bucket !== serverSnap.bucket ||
        path !== serverSnap.path ||
        pathStyle !== serverSnap.pathStyle ||
        accessKey !== serverSnap.accessKey ||
        secretKey !== serverSnap.secretKey ||
        passphrase !== serverSnap.passphrase ||
        keepStr !== serverSnap.keepStr ||
        allowPrivateIp !== serverSnap.allowPrivateIp),
  )

  const initializedRef = useRef(false)
  const dirtyRef = useRef(false)
  const forceSyncAfterSaveRef = useRef(false)
  dirtyRef.current = isDirty
  useUnsavedGuard(isDirty)

  const syncFromServer = useCallback((s: NonNullable<typeof serverSnap>) => {
    setEnabled(s.enabled)
    setType(s.type)
    setEndpoint(s.endpoint)
    setRegion(s.region)
    setBucket(s.bucket)
    setPath(s.path)
    setPathStyle(s.pathStyle)
    setAccessKey(s.accessKey)
    setSecretKey(s.secretKey)
    setPassphrase(s.passphrase)
    setKeepStr(s.keepStr)
    setAllowPrivateIp(s.allowPrivateIp)
    setFormErr('')
  }, [])

  useEffect(() => {
    if (!serverSnap) return
    if (!initializedRef.current || !dirtyRef.current || forceSyncAfterSaveRef.current) {
      initializedRef.current = true
      forceSyncAfterSaveRef.current = false
      syncFromServer(serverSnap)
    }
  }, [serverSnap, syncFromServer])

  const remoteConfigured = Boolean(settings?.endpoint)
  const remoteFilesQ = useRemoteBackups(remoteConfigured)

  const buildPayload = (): Partial<BackupRemoteSettings> => ({
    enabled,
    type,
    endpoint: endpoint.trim(),
    region: region.trim() || 'us-east-1',
    bucket: bucket.trim(),
    path: path.trim(),
    path_style: pathStyle,
    access_key: accessKey.trim(),
    secret_key: secretKey,
    passphrase,
    keep: Number(keepStr) || 14,
    allow_private_ip: allowPrivateIp,
  })

  const handleSave = async (e: FormEvent) => {
    e.preventDefault()
    const keepNum = Number(keepStr)
    if (!Number.isInteger(keepNum) || keepNum < 1 || keepNum > 365) {
      setFormErr('远程保留份数须为 1–365 的整数')
      return
    }
    if (enabled) {
      if (!endpoint.trim()) {
        setFormErr('请填写远程存储 Endpoint URL')
        return
      }
      if (type === 's3' && !bucket.trim()) {
        setFormErr('S3 模式请填写 Bucket 名称')
        return
      }
      if (passphrase !== '***' && passphrase.length < 8) {
        setFormErr('远程加密口令至少 8 位字符')
        return
      }
    }
    setFormErr('')
    try {
      const payload = buildPayload()
      await updateMut.mutateAsync(payload)
      setEndpoint(payload.endpoint ?? '')
      setRegion(payload.region ?? 'us-east-1')
      setBucket(payload.bucket ?? '')
      setPath(payload.path ?? '')
      setAccessKey(payload.access_key ?? '')
      setKeepStr(String(keepNum))
      if (secretKey) setSecretKey('***')
      if (passphrase) setPassphrase('***')
      forceSyncAfterSaveRef.current = true
      toast.success('远程存储设置已保存')
    } catch (err) {
      const msg = formatBackupApiError(err, '保存远程存储设置失败')
      setFormErr(msg)
      toast.error(msg)
    }
  }

  const handleTest = async () => {
    setTestResult(null)
    setFormErr('')
    try {
      const res = await testMut.mutateAsync(buildPayload())
      const msg = `连接成功（探测文件写入与删除耗时 ${res.latency_ms} ms）`
      setTestResult({ ok: true, msg })
      toast.success(msg)
    } catch (err) {
      const msg = formatBackupApiError(err, '连接测试失败')
      setTestResult({ ok: false, msg })
      toast.error(msg)
    }
  }

  const remoteFiles = remoteFilesQ.data?.files ?? []

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="flex flex-wrap items-center gap-2">
            <span>远程存储（异地加密备份）</span>
            {isDirty && <Badge variant="warning">有未保存修改</Badge>}
          </CardTitle>
          <CardDescription>
            支持 S3 兼容对象存储（AWS S3 / Cloudflare R2 / MinIO）与 WebDAV；每次本地备份成功后自动流式加密上传
          </CardDescription>
        </div>
        {uploading && (
          <Badge variant="info">
            <CloudUpload className="mr-1 size-3" />
            上传中…
          </Badge>
        )}
      </CardHeader>

      <CardContent className="flex flex-col gap-5">
        {loading && !settings ? (
          <div className="flex flex-col gap-3 rounded-[10px] border border-border p-4">
            <Skeleton className="h-10 w-full" />
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Skeleton className="h-16 w-full" />
              <Skeleton className="h-16 w-full" />
              <Skeleton className="h-16 w-full" />
              <Skeleton className="h-16 w-full" />
            </div>
          </div>
        ) : (
        <>
        <div className="flex flex-col gap-4">
          <form onSubmit={handleSave} className="flex flex-col gap-3 rounded-[10px] border border-border p-4">
            <div className="flex items-center justify-between gap-3">
              <div>
                <div className="text-[13px] font-medium text-foreground">启用远程异地备份</div>
                <div className="text-[12px] text-muted-foreground">
                  本地备份成功后自动加密上传，失败重试 3 次并按远程保留份数清理旧文件
                </div>
              </div>
              <Switch
                id="bkr-enabled"
                checked={enabled}
                onChange={setEnabled}
                ariaLabel="启用远程异地备份"
              />
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <Label>存储类型</Label>
                <Select
                  value={type}
                  onChange={(v) => setType(v === 'webdav' ? 'webdav' : 's3')}
                  options={[
                    { value: 's3', label: 'S3 兼容（AWS S3 / R2 / MinIO）' },
                    { value: 'webdav', label: 'WebDAV' },
                  ]}
                  className="w-full"
                />
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="bkr-keep">远程保留份数（1–365）</Label>
                <Input
                  id="bkr-keep"
                  type="number"
                  min={1}
                  max={365}
                  className="tabular-mono"
                  value={keepStr}
                  onChange={(e) => setKeepStr(e.target.value)}
                />
              </div>

              <div className="flex flex-col gap-1.5 sm:col-span-2">
                <Label htmlFor="bkr-endpoint">Endpoint URL</Label>
                <Input
                  id="bkr-endpoint"
                  className="tabular-mono"
                  value={endpoint}
                  onChange={(e) => setEndpoint(e.target.value)}
                  placeholder={type === 's3' ? 'https://s3.amazonaws.com 或 http://minio:9000' : 'https://dav.example.com/dav'}
                />
              </div>

              {type === 's3' && (
                <>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="bkr-bucket">Bucket 名称</Label>
                    <Input
                      id="bkr-bucket"
                      className="tabular-mono"
                      value={bucket}
                      onChange={(e) => setBucket(e.target.value)}
                      placeholder="zproxy-backups"
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="bkr-region">Region</Label>
                    <Input
                      id="bkr-region"
                      className="tabular-mono"
                      value={region}
                      onChange={(e) => setRegion(e.target.value)}
                      placeholder="us-east-1 或 auto（R2）"
                    />
                  </div>
                </>
              )}

              <div className="flex flex-col gap-1.5 sm:col-span-2">
                <Label htmlFor="bkr-path">{type === 's3' ? '对象前缀路径（可选）' : 'WebDAV 子目录（可选）'}</Label>
                <Input
                  id="bkr-path"
                  className="tabular-mono"
                  value={path}
                  onChange={(e) => setPath(e.target.value)}
                  placeholder="zproxy/backups"
                />
              </div>

              {type === 's3' && (
                <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border px-3 py-2 sm:col-span-2">
                  <div>
                    <div className="text-[12px] font-medium text-foreground">Path-Style 访问</div>
                    <div className="text-[11px] text-muted-foreground">
                      MinIO 与多数自建 S3 需开启；AWS S3 / R2 虚拟主机模式可关闭
                    </div>
                  </div>
                  <Switch
                    checked={pathStyle}
                    onChange={setPathStyle}
                    ariaLabel="Path-Style 访问"
                  />
                </div>
              )}

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="bkr-access-key">{type === 's3' ? 'Access Key ID' : 'WebDAV 用户名'}</Label>
                <Input
                  id="bkr-access-key"
                  className="tabular-mono"
                  autoComplete="off"
                  value={accessKey}
                  onChange={(e) => setAccessKey(e.target.value)}
                  placeholder={type === 's3' ? 'AKIA...' : 'username'}
                />
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="bkr-secret-key">{type === 's3' ? 'Secret Access Key' : 'WebDAV 密码'}</Label>
                <Input
                  id="bkr-secret-key"
                  type="password"
                  className="tabular-mono"
                  autoComplete="new-password"
                  value={secretKey}
                  onChange={(e) => setSecretKey(e.target.value)}
                  placeholder="已保存时显示 ***，不改请保留 ***"
                />
              </div>

              <div className="flex flex-col gap-1.5 sm:col-span-2">
                <Label htmlFor="bkr-passphrase" className="flex items-center gap-1.5">
                  <Lock className="size-3.5 text-muted-foreground" />
                  加密口令（强制，AES-256-GCM + scrypt）
                </Label>
                <Input
                  id="bkr-passphrase"
                  type="password"
                  className="tabular-mono"
                  autoComplete="new-password"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="至少 8 位字符；已保存时显示 ***，不改请保留 ***"
                />
              </div>
            </div>

            <div className="flex items-start gap-2 rounded-[8px] border border-warning/40 bg-warning-soft px-3 py-2 text-[12px] leading-relaxed text-foreground">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
              <span>
                所有远程备份均强制加密上传。<strong>口令丢失将无法恢复远程备份，请另行保存。</strong>
              </span>
            </div>

            <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/30 px-3 py-2.5">
              <div className="min-w-0">
                <div className="text-[13px] font-medium text-foreground">允许内网地址</div>
                <div className="text-[12px] text-muted-foreground">
                  开启后可连接局域网/容器内自建 MinIO 或 WebDAV（默认关闭；云元数据与链路本地地址仍始终拦截）
                </div>
              </div>
              <Switch
                checked={allowPrivateIp}
                onChange={setAllowPrivateIp}
                ariaLabel="允许远程备份使用内网地址"
              />
            </div>

            {formErr && <p className="m-0 text-[12px] text-destructive">{formErr}</p>}
            {testResult && (
              <div
                className={cn(
                  'rounded-[8px] border px-3 py-2 text-[12px]',
                  testResult.ok
                    ? 'border-success/35 bg-success-soft text-success'
                    : 'border-destructive/35 bg-destructive-soft text-destructive',
                )}
              >
                {testResult.msg}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-end gap-2">
              {isDirty && serverSnap && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={updateMut.isPending}
                  onClick={() => syncFromServer(serverSnap)}
                >
                  撤销
                </Button>
              )}
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={testMut.isPending}
                onClick={() => void handleTest()}
              >
                {testMut.isPending ? '测试中…' : '测试连接'}
              </Button>
              <Button
                variant="default"
                type="submit"
                size="sm"
                disabled={!isDirty || updateMut.isPending}
              >
                {updateMut.isPending ? '保存中…' : '保存'}
              </Button>
            </div>
          </form>

          {/* Last Remote Upload Status（紧凑横向摘要条，避免宽屏右侧大块留白） */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-border bg-muted/40 px-4 py-3 text-[12.5px]">
            <div className="flex flex-wrap items-center gap-2.5 min-w-0">
              <span className="font-medium text-muted-foreground">最近一次远程上传</span>
              {lastUpload ? (
                lastUpload.success ? (
                  <Badge variant="success">
                    <CheckCircle2 className="mr-1 size-3" />
                    成功
                  </Badge>
                ) : (
                  <Badge variant="destructive">失败</Badge>
                )
              ) : (
                <Badge>尚未上传</Badge>
              )}
              {lastUpload ? (
                <span className="tabular-mono truncate text-foreground">
                  {fmtTime(lastUpload.time, 'full')}
                  {lastUpload.success
                    ? ` · ${lastUpload.remote_name || lastUpload.file} (${fmtBytes(lastUpload.size)})`
                    : ` · ${lastUpload.error || '远程上传失败'}`}
                </span>
              ) : (
                <span className="text-muted-foreground">
                  保存并启用后，每次本地备份将自动流式加密同步
                </span>
              )}
            </div>
            <div className="flex items-center gap-2 text-[12px] shrink-0">
              <span className="text-muted-foreground">上次成功</span>
              <span className="tabular-mono font-medium text-foreground">
                {lastUpload?.last_success_at ? fmtTime(lastUpload.last_success_at, 'full') : '—'}
              </span>
            </div>
          </div>
        </div>

        {/* Remote Backup Files List */}
        <div>
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <h3 className="m-0 text-[13px] font-semibold text-foreground">
              远程备份列表（{remoteFiles.length}）
            </h3>
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={!remoteConfigured || remoteFilesQ.isFetching}
              onClick={() => void remoteFilesQ.refetch()}
            >
              <RefreshCw className={cn('size-3', remoteFilesQ.isFetching && 'animate-spin')} />
              刷新远程列表
            </Button>
          </div>

          {!remoteConfigured ? (
            <div className="rounded-[8px] border border-border py-6 text-center text-[13px] text-muted-foreground">
              尚未配置远程存储 Endpoint，保存配置后可在此浏览并恢复远程加密备份
            </div>
          ) : remoteFilesQ.isLoading ? (
            <Skeleton className="h-24 w-full" />
          ) : remoteFilesQ.isError ? (
            <div className="rounded-[8px] border border-destructive/35 bg-destructive-soft px-3 py-2.5 text-[12px] text-destructive">
              拉取远程备份列表失败：{formatBackupApiError(remoteFilesQ.error, '请检查远程存储配置')}
            </div>
          ) : (
            <>
              <div className="hidden overflow-hidden rounded-[8px] border border-border md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-[38%]">远程文件名（加密）</TableHead>
                      <TableHead className="w-[14%] whitespace-nowrap">来源 / 类型</TableHead>
                      <TableHead className="w-[12%] whitespace-nowrap text-right">大小</TableHead>
                      <TableHead className="w-[22%] whitespace-nowrap">上传时间</TableHead>
                      <TableHead className="w-[14%] whitespace-nowrap text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {remoteFiles.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={5} className="py-6 text-center text-muted-foreground">
                          远程存储中暂无 ZProxy 加密备份
                        </TableCell>
                      </TableRow>
                    ) : (
                      remoteFiles.map((f) => (
                        <TableRow key={f.name}>
                          <TableCell className="tabular-mono font-medium">
                            <TruncateCell text={f.name} />
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            <div className="inline-flex items-center gap-1">
                              <Badge variant="info">远程</Badge>
                              <Badge variant="default">{f.type === 'auto' ? '自动' : '手动'}</Badge>
                            </div>
                          </TableCell>
                          <TableCell className="tabular-mono whitespace-nowrap text-right">
                            {fmtBytes(f.size)}
                          </TableCell>
                          <TableCell className="tabular-mono whitespace-nowrap text-muted-foreground">
                            {f.updated_at > 0 ? fmtTime(f.updated_at, 'full') : '—'}
                          </TableCell>
                          <TableCell className="whitespace-nowrap text-right">
                            <Button
                              type="button"
                              variant="outline"
                              size="xs"
                              disabled={running}
                              onClick={() => onRestoreRemote(f)}
                            >
                              <RotateCcw className="size-3" />
                              从远程恢复
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </div>

              <div className="flex flex-col gap-2 md:hidden">
                {remoteFiles.length === 0 ? (
                  <div className="rounded-[8px] border border-border py-6 text-center text-[13px] text-muted-foreground">
                    远程存储中暂无加密备份
                  </div>
                ) : (
                  remoteFiles.map((f) => (
                    <div
                      key={f.name}
                      className="flex flex-col gap-2 rounded-[8px] border border-border bg-card p-3"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="tabular-mono truncate text-[12px] font-semibold">{f.name}</span>
                        <Badge variant="info">远程</Badge>
                      </div>
                      <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                        <span>{fmtBytes(f.size)}</span>
                        <span>{f.updated_at > 0 ? fmtTime(f.updated_at, 'full') : '—'}</span>
                      </div>
                      <div className="flex items-center justify-end border-t border-border pt-2">
                        <Button
                          type="button"
                          variant="outline"
                          size="xs"
                          disabled={running}
                          onClick={() => onRestoreRemote(f)}
                        >
                          <RotateCcw className="size-3" />
                          从远程恢复
                        </Button>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </>
          )}
        </div>
        </>
        )}
      </CardContent>
    </Card>
  )
}
