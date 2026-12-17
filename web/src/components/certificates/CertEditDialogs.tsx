import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, ExternalLink, FileUp, RefreshCw, Upload } from 'lucide-react'
import { toast } from 'sonner'
import {
  CertInUseError,
  certKeys,
  useDeleteCertificate,
  useRenewCertificate,
  useUpdateCertificate,
} from '@/api/certificates'
import { ApiError } from '@/api/http'
import { isValidDisplayName } from '@/lib/displayName'
import { useModalDirty } from '@/lib/useDirtyForm'
import type { CertInboundRef, Certificate } from '@/api/types'
import { ProtocolBadge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { CertTaskProgressPanel, CertTextarea, FieldError, FieldHint } from './CertShared'

export function EditCertDialog({
  cert,
  open,
  onOpenChange,
}: {
  cert: Certificate | null
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const [name, setName] = useState('')
  const [autoRenew, setAutoRenew] = useState(false)
  const [replaceMaterial, setReplaceMaterial] = useState(false)
  const [certPem, setCertPem] = useState('')
  const [keyPem, setKeyPem] = useState('')
  const [errMsg, setErrMsg] = useState('')

  const certFileRef = useRef<HTMLInputElement>(null)
  const keyFileRef = useRef<HTMLInputElement>(null)

  const updateMut = useUpdateCertificate(cert?.id ?? 0)

  const { dirty: isDirty, rebaseline } = useModalDirty(open && Boolean(cert), {
    name,
    autoRenew,
    replaceMaterial,
    certPem,
    keyPem,
  })
  const initCertIdRef = useRef<number | null>(null)
  const certId = cert?.id ?? null

  useEffect(() => {
    if (!open || !cert) {
      initCertIdRef.current = null
      return
    }
    if (initCertIdRef.current === cert.id) return
    initCertIdRef.current = cert.id
    setName(cert.name)
    setAutoRenew(cert.auto_renew)
    setReplaceMaterial(cert.needs_reentry)
    setCertPem('')
    setKeyPem('')
    setErrMsg('')
    rebaseline()
    // 仅在弹窗打开或切换证书时初始化，避免后台 refetch 冲掉未保存输入
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, certId, rebaseline])

  const readFileText = (file: File | undefined, onLoaded: (txt: string) => void) => {
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        onLoaded(reader.result.trim())
      }
    }
    reader.readAsText(file)
  }

  const handleSave = async () => {
    if (!cert) return
    setErrMsg('')
    const trimmed = name.trim()
    if (!isValidDisplayName(trimmed)) {
      setErrMsg('证书名称需为 1–64 个字符')
      return
    }
    const payload: {
      name?: string
      auto_renew?: boolean
      cert_pem?: string
      key_pem?: string
    } = {
      name: trimmed,
      auto_renew: autoRenew,
    }
    if (replaceMaterial) {
      if (!certPem.trim() || !keyPem.trim()) {
        setErrMsg('替换证书内容时必须同时提供证书（PEM）和私钥（PEM）')
        return
      }
      payload.cert_pem = certPem.trim()
      payload.key_pem = keyPem.trim()
    }
    try {
      await updateMut.mutateAsync(payload)
      toast.success(replaceMaterial ? '已更新证书并通知关联服务器热替换' : '已保存证书设置')
      onOpenChange(false)
    } catch (err) {
      setErrMsg(err instanceof ApiError ? err.message : '更新证书失败')
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={isDirty}
      closeable={!updateMut.isPending}
      title={`编辑证书${cert ? `：${cert.name}` : ''}`}
      description="修改名称、自动续期开关，或替换证书与私钥内容（替换后将自动热下发至引用此证书的服务器）。"
      wide={replaceMaterial}
      footer={({ requestClose }) => (
        <>
          <Button variant="outline" onClick={requestClose} disabled={updateMut.isPending}>
            取消
          </Button>
          <Button variant="default" onClick={() => void handleSave()} disabled={updateMut.isPending}>
            {updateMut.isPending ? '保存中…' : '保存更改'}
          </Button>
        </>
      )}
    >
      <div className="flex flex-col gap-4">
        <div>
          <Label htmlFor="edit-cert-name">证书名称</Label>
          <Input
            id="edit-cert-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </div>

        {cert?.source === 'acme' && (
          <label className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/40 px-3.5 py-2.5 cursor-pointer">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-[13px] font-medium text-foreground">
                <RefreshCw className="size-3.5 text-primary-ink" />
                自动续期
              </div>
              <div className="text-[12px] text-muted-foreground">到期前 30 天自动续期并热下发</div>
            </div>
            <input
              type="checkbox"
              checked={autoRenew}
              onChange={(e) => setAutoRenew(e.target.checked)}
              className="size-4 accent-[var(--primary)] cursor-pointer"
            />
          </label>
        )}

        <label className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/40 px-3.5 py-2.5 cursor-pointer">
          <div className="min-w-0">
            <div className="text-[13px] font-medium text-foreground">替换证书与私钥内容</div>
            <div className="text-[12px] text-muted-foreground">
              上传新的 PEM 证书链与私钥覆盖当前证书材料
            </div>
          </div>
          <input
            type="checkbox"
            checked={replaceMaterial}
            onChange={(e) => setReplaceMaterial(e.target.checked)}
            className="size-4 accent-[var(--primary)] cursor-pointer"
          />
        </label>

        {replaceMaterial && (
          <div className="flex flex-col gap-3 rounded-[8px] border border-border bg-muted/20 p-3.5">
            <div>
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <Label htmlFor="edit-cert-pem" className="mb-0">
                  新证书内容（PEM）
                </Label>
                <input
                  ref={certFileRef}
                  type="file"
                  accept=".pem,.crt,.cer,.txt"
                  className="hidden"
                  onChange={(e) => readFileText(e.target.files?.[0], setCertPem)}
                />
                <Button type="button" size="xs" variant="outline" onClick={() => certFileRef.current?.click()}>
                  <FileUp className="size-3.5" />
                  选择文件
                </Button>
              </div>
              <CertTextarea
                id="edit-cert-pem"
                value={certPem}
                onChange={(e) => setCertPem(e.target.value)}
                rows={4}
                placeholder="-----BEGIN CERTIFICATE-----"
                className="font-mono text-[12px]"
              />
            </div>

            <div>
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <Label htmlFor="edit-key-pem" className="mb-0">
                  新私钥内容（PEM）
                </Label>
                <input
                  ref={keyFileRef}
                  type="file"
                  accept=".pem,.key,.txt"
                  className="hidden"
                  onChange={(e) => readFileText(e.target.files?.[0], setKeyPem)}
                />
                <Button type="button" size="xs" variant="outline" onClick={() => keyFileRef.current?.click()}>
                  <Upload className="size-3.5" />
                  选择文件
                </Button>
              </div>
              <CertTextarea
                id="edit-key-pem"
                value={keyPem}
                onChange={(e) => setKeyPem(e.target.value)}
                rows={4}
                placeholder="-----BEGIN PRIVATE KEY-----"
                className="font-mono text-[12px]"
              />
              <FieldHint>提交后将校验证书与私钥匹配性并重新加密存储。</FieldHint>
            </div>
          </div>
        )}

        {errMsg && <FieldError>{errMsg}</FieldError>}
      </div>
    </Dialog>
  )
}

export function RenewCertDialog({
  cert,
  open,
  onOpenChange,
}: {
  cert: Certificate | null
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const qc = useQueryClient()
  const renewMut = useRenewCertificate()
  const [taskId, setTaskId] = useState<string | null>(null)
  const [startErr, setStartErr] = useState('')
  const [finished, setFinished] = useState(false)

  useEffect(() => {
    if (!open) {
      setTaskId(null)
      setStartErr('')
      setFinished(false)
    }
  }, [open])

  const handleStart = async () => {
    if (!cert) return
    setStartErr('')
    try {
      const res = await renewMut.mutateAsync(cert.id)
      setTaskId(res.task_id)
      setFinished(false)
    } catch (err) {
      setStartErr(err instanceof ApiError ? err.message : '发起续期任务失败')
    }
  }

  const handleSucceeded = useCallback(() => {
    setFinished(true)
    if (cert) {
      void qc.invalidateQueries({ queryKey: certKeys.detail(cert.id) })
    }
    void qc.invalidateQueries({ queryKey: certKeys.all })
    toast.success(`证书「${cert?.name ?? ''}」续期成功并已触发热下发`)
  }, [cert, qc])

  const handleFailed = useCallback(() => {
    setFinished(true)
    if (cert) {
      void qc.invalidateQueries({ queryKey: certKeys.detail(cert.id) })
    }
    void qc.invalidateQueries({ queryKey: certKeys.all })
  }, [cert, qc])

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={`续期证书${cert ? `：${cert.name}` : ''}`}
      description={
        taskId
          ? '实时跟踪 ACME 续期步骤日志。'
          : '将使用已关联的 DNS 凭据发起 ACME DNS-01 续期，成功后自动热替换到所有关联服务器。'
      }
      wide={Boolean(taskId)}
      footer={
        taskId ? (
          <Button variant={finished ? 'default' : 'outline'} onClick={() => onOpenChange(false)}>
            {finished ? '完成并关闭' : '后台运行'}
          </Button>
        ) : (
          <>
            <Button variant="outline" onClick={() => onOpenChange(false)} disabled={renewMut.isPending}>
              取消
            </Button>
            <Button variant="default" onClick={() => void handleStart()} disabled={renewMut.isPending}>
              <RefreshCw className={renewMut.isPending ? 'animate-spin' : undefined} />
              {renewMut.isPending ? '发起中…' : '立即续期'}
            </Button>
          </>
        )
      }
    >
      {taskId ? (
        <CertTaskProgressPanel
          taskId={taskId}
          title={`续期：${cert?.name ?? ''}`}
          onSucceeded={handleSucceeded}
          onFailed={handleFailed}
        />
      ) : (
        <div className="flex flex-col gap-3">
          {cert && (
            <div className="rounded-[8px] border border-border bg-muted/40 p-3 text-[13px]">
              <div className="text-muted-foreground">涵盖域名：</div>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {cert.domains.map((d) => (
                  <span
                    key={d}
                    className="tabular-mono rounded-[4px] border border-border bg-card px-2 py-0.5 text-[12px]"
                  >
                    {d}
                  </span>
                ))}
              </div>
            </div>
          )}
          {startErr && <FieldError>{startErr}</FieldError>}
        </div>
      )}
    </Dialog>
  )
}

export function DeleteCertDialog({
  cert,
  open,
  onOpenChange,
  onDeleted,
}: {
  cert: Certificate | null
  open: boolean
  onOpenChange: (open: boolean) => void
  onDeleted?: () => void
}) {
  const deleteMut = useDeleteCertificate()
  const [inUseRefs, setInUseRefs] = useState<CertInboundRef[]>([])
  const [errMsg, setErrMsg] = useState('')

  useEffect(() => {
    if (!open) {
      setInUseRefs([])
      setErrMsg('')
    }
  }, [open])

  const handleConfirm = async () => {
    if (!cert) return
    setErrMsg('')
    setInUseRefs([])
    try {
      await deleteMut.mutateAsync(cert.id)
      toast.success(`已删除证书「${cert.name}」`)
      onOpenChange(false)
      onDeleted?.()
    } catch (err) {
      if (err instanceof CertInUseError) {
        setInUseRefs(err.inbounds)
        setErrMsg(err.message)
      } else {
        setErrMsg(err instanceof ApiError ? err.message : '删除证书失败')
      }
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="删除证书"
      description={cert ? `确定要永久删除证书「${cert.name}」吗？此操作不可撤销。` : undefined}
      footer={
        <>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={deleteMut.isPending}>
            取消
          </Button>
          <Button
            variant="destructive"
            onClick={() => void handleConfirm()}
            disabled={deleteMut.isPending || inUseRefs.length > 0}
          >
            {deleteMut.isPending ? '删除中…' : '确认删除'}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        {inUseRefs.length > 0 ? (
          <div className="rounded-[8px] border border-destructive-border bg-destructive-soft p-3.5 text-[12.5px]">
            <div className="flex items-center gap-2 font-semibold text-destructive">
              <AlertTriangle className="size-4 shrink-0" />
              无法删除：以下 {inUseRefs.length} 个入站正在引用该证书
            </div>
            <p className="mt-1 text-foreground-secondary">
              请先在对应入站中切换其他证书或移除引用后再删除。
            </p>
            <div className="mt-2.5 flex flex-col gap-1.5">
              {inUseRefs.map((ref) => (
                <Link
                  key={ref.inbound_id}
                  to="/inbounds/$inboundId"
                  params={{ inboundId: String(ref.inbound_id) }}
                  onClick={() => onOpenChange(false)}
                  className="flex items-center justify-between gap-2 rounded-[6px] border border-border bg-card px-2.5 py-2 text-[12.5px] text-foreground no-underline hover:bg-accent"
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <ProtocolBadge protocol={ref.protocol} />
                    <span className="tabular-mono truncate font-medium">{ref.tag}</span>
                    <span className="truncate text-muted-foreground">({ref.node_name})</span>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5 text-muted-foreground">
                    <span className="tabular-mono text-[12px]">:{ref.port}</span>
                    <ExternalLink className="size-3.5" />
                  </div>
                </Link>
              ))}
            </div>
          </div>
        ) : (
          errMsg && <FieldError>{errMsg}</FieldError>
        )}
      </div>
    </Dialog>
  )
}
