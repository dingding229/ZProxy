import { useCallback, useEffect, useRef, useState } from 'react'
import { useNavigate } from '@tanstack/react-router'
import { useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, FileUp, RefreshCw, ShieldCheck, Upload } from 'lucide-react'
import { toast } from 'sonner'
import {
  certKeys,
  useACMEIssueCertificate,
  useACMESettings,
  useDNSCredentials,
  useSelfSignedCertificate,
  useUploadCertificate,
} from '@/api/certificates'
import { ApiError } from '@/api/http'
import { useModalDirty } from '@/lib/useDirtyForm'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Tabs } from '@/components/ui/tabs'
import {
  CertTaskProgressPanel,
  CertTextarea,
  FieldError,
  FieldHint,
} from './CertShared'
import { parseDomainInput } from './certUtils'

type CreateMode = 'upload' | 'selfsigned' | 'acme'

export function CreateCertDialog({
  open,
  onOpenChange,
  onNavigateToDNS,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onNavigateToDNS?: () => void
}) {
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [mode, setMode] = useState<CreateMode>('acme')

  // Upload state
  const [upName, setUpName] = useState('')
  const [certPem, setCertPem] = useState('')
  const [keyPem, setKeyPem] = useState('')
  const certFileRef = useRef<HTMLInputElement>(null)
  const keyFileRef = useRef<HTMLInputElement>(null)

  // Self-signed state
  const [ssName, setSsName] = useState('')
  const [ssDomainsRaw, setSsDomainsRaw] = useState('')
  const [ssDays, setSsDays] = useState('3650')

  // ACME state
  const [acmeName, setAcmeName] = useState('')
  const [acmeDomainsRaw, setAcmeDomainsRaw] = useState('')
  const [dnsCredId, setDnsCredId] = useState('')
  const [acmeEmail, setAcmeEmail] = useState('')
  const [autoRenew, setAutoRenew] = useState(true)
  const [activeTaskId, setActiveTaskId] = useState<string | null>(null)
  const [taskDone, setTaskDone] = useState(false)

  const [formErr, setFormErr] = useState('')

  const dnsQ = useDNSCredentials({ enabled: open })
  const acmeSettingsQ = useACMESettings({ enabled: open })
  const uploadMut = useUploadCertificate()
  const selfSignedMut = useSelfSignedCertificate()
  const acmeMut = useACMEIssueCertificate()

  const dnsCreds = dnsQ.data ?? []
  const usableCreds = dnsCreds.filter((c) => !c.needs_reentry)

  const { dirty: isDirty, rebaselineIfClean } = useModalDirty(
    open && !activeTaskId,
    {
      upName,
      certPem,
      keyPem,
      ssName,
      ssDomainsRaw,
      ssDays,
      acmeName,
      acmeDomainsRaw,
      dnsCredId,
      acmeEmail,
      autoRenew,
    },
    { ready: !dnsQ.isLoading },
  )

  useEffect(() => {
    if (!open) {
      setFormErr('')
      setActiveTaskId(null)
      setTaskDone(false)
      return
    }
    if (!dnsCredId && usableCreds.length > 0) {
      setDnsCredId(String(usableCreds[0].id))
      rebaselineIfClean()
    }
  }, [open, dnsCredId, usableCreds, rebaselineIfClean])

  const navTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const clearNavTimer = useCallback(() => {
    if (navTimerRef.current !== null) {
      clearTimeout(navTimerRef.current)
      navTimerRef.current = null
    }
  }, [])

  useEffect(() => clearNavTimer, [clearNavTimer])

  const resetForm = useCallback(() => {
    clearNavTimer()
    setUpName('')
    setCertPem('')
    setKeyPem('')
    setSsName('')
    setSsDomainsRaw('')
    setSsDays('3650')
    setAcmeName('')
    setAcmeDomainsRaw('')
    setAcmeEmail('')
    setAutoRenew(true)
    setActiveTaskId(null)
    setTaskDone(false)
    setFormErr('')
  }, [clearNavTimer])

  const handleClose = useCallback(
    (nextOpen: boolean) => {
      if (!nextOpen) {
        resetForm()
      }
      onOpenChange(nextOpen)
    },
    [onOpenChange, resetForm],
  )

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

  const handleSubmitUpload = async () => {
    setFormErr('')
    const name = upName.trim()
    if (!name || name.length > 64) {
      setFormErr('请输入 1–64 个字符的证书名称')
      return
    }
    if (!certPem.trim() || !keyPem.trim()) {
      setFormErr('请同时提供证书（PEM）和私钥（PEM）内容')
      return
    }
    try {
      const created = await uploadMut.mutateAsync({
        name,
        cert_pem: certPem.trim(),
        key_pem: keyPem.trim(),
      })
      toast.success(`已上传证书「${created.name}」`)
      handleClose(false)
      void navigate({ to: '/certificates/$certificateId', params: { certificateId: String(created.id) } })
    } catch (err) {
      setFormErr(err instanceof ApiError ? err.message : '上传证书失败')
    }
  }

  const handleSubmitSelfSigned = async () => {
    setFormErr('')
    const name = ssName.trim()
    if (!name || name.length > 64) {
      setFormErr('请输入 1–64 个字符的证书名称')
      return
    }
    const domains = parseDomainInput(ssDomainsRaw)
    if (domains.length === 0) {
      setFormErr('请至少填写一个域名或 IP')
      return
    }
    const days = Number(ssDays)
    if (!Number.isInteger(days) || days < 1 || days > 36500) {
      setFormErr('有效天数需为 1–36500 之间的整数')
      return
    }
    try {
      const created = await selfSignedMut.mutateAsync({ name, domains, days })
      toast.success(`已生成自签证书「${created.name}」`)
      handleClose(false)
      void navigate({ to: '/certificates/$certificateId', params: { certificateId: String(created.id) } })
    } catch (err) {
      setFormErr(err instanceof ApiError ? err.message : '生成自签证书失败')
    }
  }

  const handleSubmitACME = async () => {
    setFormErr('')
    const name = acmeName.trim()
    if (!name || name.length > 64) {
      setFormErr('请输入 1–64 个字符的证书名称')
      return
    }
    const domains = parseDomainInput(acmeDomainsRaw)
    if (domains.length === 0) {
      setFormErr('请至少填写一个域名（支持 *.example.com 通配符）')
      return
    }
    const credNum = Number(dnsCredId)
    if (!Number.isInteger(credNum) || credNum <= 0) {
      setFormErr('请选择一个可用的 DNS 凭据')
      return
    }
    try {
      const accepted = await acmeMut.mutateAsync({
        name,
        domains,
        dns_credential_id: credNum,
        email: acmeEmail.trim(),
        auto_renew: autoRenew,
      })
      setActiveTaskId(accepted.task_id)
      setTaskDone(false)
    } catch (err) {
      setFormErr(err instanceof ApiError ? err.message : '提交 ACME 申请任务失败')
    }
  }

  const handleTaskSucceeded = useCallback(
    (certId: number) => {
      setTaskDone(true)
      void qc.invalidateQueries({ queryKey: certKeys.all })
      toast.success('ACME 证书签发成功')
      if (certId > 0) {
        clearNavTimer()
        navTimerRef.current = setTimeout(() => {
          navTimerRef.current = null
          handleClose(false)
          void navigate({ to: '/certificates/$certificateId', params: { certificateId: String(certId) } })
        }, 700)
      }
    },
    [clearNavTimer, handleClose, navigate, qc],
  )

  const handleTaskFailed = useCallback(() => {
    setTaskDone(true)
  }, [])

  const isSubmitting = uploadMut.isPending || selfSignedMut.isPending || acmeMut.isPending

  const ssParsed = parseDomainInput(ssDomainsRaw)
  const acmeParsed = parseDomainInput(acmeDomainsRaw)

  return (
    <Dialog
      open={open}
      onOpenChange={handleClose}
      dirty={isDirty}
      closeable={!isSubmitting}
      title={activeTaskId ? 'ACME 证书申请进度' : '新建证书'}
      description={
        activeTaskId
          ? '正在通过 DNS-01 质询签发证书，完成后将自动跳转至证书详情。'
          : '选择手动上传、生成自签证书或通过 ACME 自动签发受信任证书。'
      }
      wide
      footer={({ requestClose }) =>
        activeTaskId ? (
          <div className="flex items-center gap-2">
            {taskDone && (
              <Button variant="outline" onClick={() => setActiveTaskId(null)}>
                返回修改参数
              </Button>
            )}
            <Button variant={taskDone ? 'default' : 'outline'} onClick={() => handleClose(false)}>
              {taskDone ? '关闭' : '后台继续运行'}
            </Button>
          </div>
        ) : (
          <>
            <Button variant="outline" onClick={requestClose} disabled={isSubmitting}>
              取消
            </Button>
            <Button
              variant="default"
              disabled={isSubmitting}
              onClick={() => {
                if (mode === 'upload') void handleSubmitUpload()
                else if (mode === 'selfsigned') void handleSubmitSelfSigned()
                else void handleSubmitACME()
              }}
            >
              {mode === 'upload' && (uploadMut.isPending ? '上传中…' : '上传证书')}
              {mode === 'selfsigned' && (selfSignedMut.isPending ? '生成中…' : '生成自签证书')}
              {mode === 'acme' && (acmeMut.isPending ? '提交中…' : '开始 ACME 申请')}
            </Button>
          </>
        )
      }
    >
      {activeTaskId ? (
        <CertTaskProgressPanel
          taskId={activeTaskId}
          title={`ACME 签发：${acmeName.trim()}`}
          onSucceeded={handleTaskSucceeded}
          onFailed={handleTaskFailed}
        />
      ) : (
        <div className="flex flex-col gap-4">
          <Tabs
            value={mode}
            onChange={(v) => {
              setMode(v)
              setFormErr('')
            }}
            items={[
              { value: 'acme', label: 'ACME 申请' },
              { value: 'upload', label: '手动上传' },
              { value: 'selfsigned', label: '自签证书' },
            ]}
          />

          {mode === 'upload' && (
            <div className="flex flex-col gap-3.5">
              <div>
                <Label htmlFor="cert-up-name">证书名称</Label>
                <Input
                  id="cert-up-name"
                  value={upName}
                  onChange={(e) => setUpName(e.target.value)}
                  placeholder="例如：prod-wildcard-2026"
                  maxLength={64}
                />
                <FieldHint>1–64 个字符，在证书库中唯一标识该证书。</FieldHint>
              </div>

              <div>
                <div className="mb-1.5 flex items-center justify-between gap-2">
                  <Label htmlFor="cert-up-pem" className="mb-0">
                    证书内容（Fullchain PEM）
                  </Label>
                  <input
                    ref={certFileRef}
                    type="file"
                    accept=".pem,.crt,.cer,.txt"
                    className="hidden"
                    onChange={(e) => readFileText(e.target.files?.[0], setCertPem)}
                  />
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    onClick={() => certFileRef.current?.click()}
                  >
                    <FileUp className="size-3.5" />
                    选择文件
                  </Button>
                </div>
                <CertTextarea
                  id="cert-up-pem"
                  value={certPem}
                  onChange={(e) => setCertPem(e.target.value)}
                  placeholder="-----BEGIN CERTIFICATE-----&#10;..."
                  rows={5}
                  className="font-mono text-[12px]"
                />
              </div>

              <div>
                <div className="mb-1.5 flex items-center justify-between gap-2">
                  <Label htmlFor="cert-up-key" className="mb-0">
                    私钥内容（Private Key PEM）
                  </Label>
                  <input
                    ref={keyFileRef}
                    type="file"
                    accept=".pem,.key,.txt"
                    className="hidden"
                    onChange={(e) => readFileText(e.target.files?.[0], setKeyPem)}
                  />
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    onClick={() => keyFileRef.current?.click()}
                  >
                    <Upload className="size-3.5" />
                    选择文件
                  </Button>
                </div>
                <CertTextarea
                  id="cert-up-key"
                  value={keyPem}
                  onChange={(e) => setKeyPem(e.target.value)}
                  placeholder="-----BEGIN PRIVATE KEY-----&#10;..."
                  rows={5}
                  className="font-mono text-[12px]"
                />
                <FieldHint>私钥上传后使用主控密钥加密存储，之后不会在接口或界面回显。</FieldHint>
              </div>
            </div>
          )}

          {mode === 'selfsigned' && (
            <div className="flex flex-col gap-3.5">
              <div>
                <Label htmlFor="cert-ss-name">证书名称</Label>
                <Input
                  id="cert-ss-name"
                  value={ssName}
                  onChange={(e) => setSsName(e.target.value)}
                  placeholder="例如：dev-selfsigned"
                  maxLength={64}
                />
              </div>

              <div>
                <Label htmlFor="cert-ss-domains">域名 / IP 列表</Label>
                <CertTextarea
                  id="cert-ss-domains"
                  value={ssDomainsRaw}
                  onChange={(e) => setSsDomainsRaw(e.target.value)}
                  placeholder="每行或用逗号分隔，例如：&#10;node.example.com&#10;*.internal.local"
                  rows={3}
                  className="font-mono text-[12.5px]"
                />
                {ssParsed.length > 0 && (
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    {ssParsed.map((d) => (
                      <span
                        key={d}
                        className="tabular-mono rounded-[4px] border border-border bg-muted px-1.5 py-0.5 text-[11px] text-foreground-secondary"
                      >
                        {d}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div>
                <Label htmlFor="cert-ss-days">有效天数</Label>
                <div className="flex flex-wrap items-center gap-2">
                  <Input
                    id="cert-ss-days"
                    type="number"
                    min={1}
                    max={36500}
                    value={ssDays}
                    onChange={(e) => setSsDays(e.target.value)}
                    className="tabular-mono w-32"
                  />
                  {[
                    { label: '1 年 (365)', v: '365' },
                    { label: '5 年 (1825)', v: '1825' },
                    { label: '10 年 (3650)', v: '3650' },
                  ].map((p) => (
                    <Button
                      key={p.v}
                      type="button"
                      size="xs"
                      variant={ssDays === p.v ? 'default' : 'outline'}
                      onClick={() => setSsDays(p.v)}
                    >
                      {p.label}
                    </Button>
                  ))}
                </div>
                <FieldHint>
                  <ShieldCheck className="mr-1 inline size-3.5 text-muted-foreground" />
                  适用于内网或测试场景，客户端需信任证书或跳过校验。
                </FieldHint>
              </div>
            </div>
          )}

          {mode === 'acme' && (
            <div className="flex flex-col gap-3.5">
              {dnsCreds.length === 0 ? (
                <div className="flex items-start gap-2.5 rounded-[8px] border border-warning-border bg-warning-soft p-3 text-[12.5px] text-warning">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <div className="flex-1">
                    <div className="font-semibold">尚未配置 DNS 凭据</div>
                    <div className="mt-0.5">
                      ACME DNS-01 申请需要至少一条 DNS 凭据（如 Cloudflare API Token）。
                    </div>
                    {onNavigateToDNS && (
                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        className="mt-2"
                        onClick={() => {
                          handleClose(false)
                          onNavigateToDNS()
                        }}
                      >
                        前往添加 DNS 凭据
                      </Button>
                    )}
                  </div>
                </div>
              ) : null}

              <div>
                <Label htmlFor="cert-acme-name">证书名称</Label>
                <Input
                  id="cert-acme-name"
                  value={acmeName}
                  onChange={(e) => setAcmeName(e.target.value)}
                  placeholder="例如：example-wildcard"
                  maxLength={64}
                />
              </div>

              <div>
                <Label htmlFor="cert-acme-domains">域名列表（支持 *. 通配符）</Label>
                <CertTextarea
                  id="cert-acme-domains"
                  value={acmeDomainsRaw}
                  onChange={(e) => setAcmeDomainsRaw(e.target.value)}
                  placeholder="每行或逗号分隔，例如：&#10;example.com&#10;*.example.com"
                  rows={3}
                  className="font-mono text-[12.5px]"
                />
                {acmeParsed.length > 0 && (
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    {acmeParsed.map((d) => (
                      <span
                        key={d}
                        className="tabular-mono rounded-[4px] border border-primary-border bg-primary-soft px-1.5 py-0.5 text-[11px] text-primary-ink"
                      >
                        {d}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div>
                <Label>DNS 凭据</Label>
                <Select
                  value={dnsCredId}
                  onChange={setDnsCredId}
                  placeholder="选择 DNS 凭据"
                  className="w-full"
                  options={dnsCreds.map((c) => ({
                    value: String(c.id),
                    label: `${c.name} (${c.provider})`,
                    disabled: c.needs_reentry,
                    badge: c.needs_reentry ? '需重录 Token' : c.zone_hint || undefined,
                  }))}
                />
              </div>

              <div>
                <Label htmlFor="cert-acme-email">联系邮箱（可选）</Label>
                <Input
                  id="cert-acme-email"
                  type="email"
                  value={acmeEmail}
                  onChange={(e) => setAcmeEmail(e.target.value)}
                  placeholder={
                    acmeSettingsQ.data?.default_email
                      ? `留空将使用默认邮箱：${acmeSettingsQ.data.default_email}`
                      : 'ops@example.com'
                  }
                />
                <FieldHint>用于 ACME 账户注册及证书到期通知。</FieldHint>
              </div>

              <label className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/40 px-3.5 py-2.5 cursor-pointer">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-[13px] font-medium text-foreground">
                    <RefreshCw className="size-3.5 text-primary-ink" />
                    自动续期
                  </div>
                  <div className="text-[12px] text-muted-foreground">
                    到期前 30 天自动通过 DNS-01 续期并热下发到关联服务器
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={autoRenew}
                  onChange={(e) => setAutoRenew(e.target.checked)}
                  className="size-4 accent-[var(--primary)] cursor-pointer"
                />
              </label>
            </div>
          )}

          {formErr && <FieldError>{formErr}</FieldError>}
        </div>
      )}
    </Dialog>
  )
}
