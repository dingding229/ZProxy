import { useEffect, useMemo } from 'react'
import { Link } from '@tanstack/react-router'
import { AlertTriangle, RefreshCw, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { useCertificates } from '@/api/certificates'
import { useGenerateTLSSelfSigned } from '@/api/inbounds'
import { ApiError } from '@/api/http'
import { formatCertDate, isCertExpiringSoon } from '@/lib/protocols'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { SegmentedControl } from '@/components/ui/tabs'
import type { SectionProps } from '../types'
import {
  certCoversDomain,
  hasOnlyWildcardDomains,
  isValidTlsDomain,
  normalizeTlsDomain,
  splitCertDomains,
} from './tlsDomain'

export function TlsSecuritySection({ form, isEdit }: SectionProps) {
  const selfSignedMut = useGenerateTLSSelfSigned()
  const certsQ = useCertificates()
  const certs = certsQ.data ?? []

  const certMode = form.watch('tls.certMode')
  const certId = form.watch('tls.certId')
  const serverName = form.watch('tls.serverName')
  const selfSignedHost = form.watch('tls.selfSignedHost')
  const certPem = form.watch('tls.certPem')
  const keyPem = form.watch('tls.keyPem')
  const certInfo = form.watch('tls.certInfo')
  const tlsErrors = form.formState.errors.tls

  const selectedCert = certId ? certs.find((c) => c.id === certId) : undefined

  const activeCertDomains = useMemo(() => {
    if (certMode === 'library') {
      return selectedCert?.domains ?? []
    }
    if (certInfo?.sans && certInfo.sans.length > 0) {
      return certInfo.sans
    }
    if (certInfo?.subject_cn) {
      return [certInfo.subject_cn]
    }
    return []
  }, [certMode, selectedCert?.domains, certInfo?.sans, certInfo?.subject_cn])

  useEffect(() => {
    const prev = form.getValues('tls.certDomains')
    if (
      prev.length !== activeCertDomains.length ||
      prev.some((d, i) => d !== activeCertDomains[i])
    ) {
      form.setValue('tls.certDomains', activeCertDomains, { shouldDirty: false })
    }
  }, [activeCertDomains, form])

  const { exact: exactDomains, wildcards: wildcardDomains } = useMemo(
    () => splitCertDomains(activeCertDomains),
    [activeCertDomains],
  )
  const onlyWildcard = useMemo(
    () => hasOnlyWildcardDomains(activeCertDomains),
    [activeCertDomains],
  )

  const liveDomainError = useMemo(() => {
    const raw = serverName.trim()
    if (!raw) return ''
    if (!isValidTlsDomain(raw)) {
      return '服务器域名格式无效，请填写合法域名（如 hk.example.com）'
    }
    if (activeCertDomains.length > 0 && !certCoversDomain(activeCertDomains, raw)) {
      return `服务器域名「${normalizeTlsDomain(raw)}」未被当前证书覆盖（通配符仅匹配一级子域；证书域名：${activeCertDomains.join(', ')}）`
    }
    return ''
  }, [serverName, activeCertDomains])

  const domainPlaceholder = useMemo(() => {
    if (wildcardDomains.length > 0) {
      return `例如：hk.${wildcardDomains[0].slice(2)}`
    }
    if (exactDomains.length > 0) {
      return `留空自动使用 ${exactDomains[0]}`
    }
    return '留空自动根据证书或服务器地址选择'
  }, [wildcardDomains, exactDomains])

  const handleGenSelfSigned = async () => {
    const sn = selfSignedHost.trim()
    if (!sn) {
      form.setError('tls.selfSignedHost', { message: '请输入域名或 IP 地址' })
      return
    }
    try {
      const res = await selfSignedMut.mutateAsync(sn)
      form.setValue('tls.certPem', res.cert_pem, { shouldDirty: true })
      form.setValue('tls.keyPem', res.key_pem, { shouldDirty: true })
      form.setValue('tls.certInfo', res.cert_info ?? null)
      form.clearErrors(['tls.selfSignedHost', 'tls.serverName', 'tls.certPem', 'tls.keyPem'])
      toast.success(`已为 ${sn} 生成自签证书`)
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : '生成自签证书失败'
      form.setError('tls.selfSignedHost', { message: msg })
      toast.error(msg)
    }
  }

  return (
    <div className="flex flex-col gap-2.5 sm:col-span-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Label>TLS 证书配置</Label>
        <SegmentedControl
          value={certMode}
          onChange={(v) => {
            form.setValue('tls.certMode', v, { shouldDirty: true })
            form.clearErrors(['tls.certId', 'tls.certPem', 'tls.keyPem'])
          }}
          items={[
            { value: 'library', label: '从证书库选择' },
            { value: 'selfsigned', label: '生成自签证书' },
            { value: 'paste', label: '粘贴 PEM' },
          ]}
        />
      </div>

      {certMode !== 'library' && certInfo && (
        <div
          className={cn(
            'flex flex-wrap items-center justify-between gap-2 rounded-[6px] border px-3 py-2 text-[12px]',
            isCertExpiringSoon(certInfo.not_after)
              ? 'border-warning-border bg-warning-soft text-warning'
              : 'border-border bg-muted text-foreground-secondary',
          )}
        >
          <div className="flex min-w-0 items-center gap-2">
            <ShieldCheck className="size-4 shrink-0" />
            <div className="min-w-0">
              <div className="truncate font-semibold text-foreground">
                CN: <span className="tabular-mono">{certInfo.subject_cn || '—'}</span>
              </div>
              {certInfo.sans.length > 0 && (
                <div className="tabular-mono truncate text-[11px] text-muted-foreground">
                  SAN: {certInfo.sans.join(', ')}
                </div>
              )}
            </div>
          </div>
          <Badge variant={isCertExpiringSoon(certInfo.not_after) ? 'warning' : 'success'}>
            到期 {formatCertDate(certInfo.not_after)}
          </Badge>
        </div>
      )}

      {certMode === 'library' ? (
        <div className="flex flex-col gap-2 rounded-[6px] border border-border bg-muted p-3">
          <div className="flex items-center justify-between gap-2">
            <Label>选择证书库中的证书</Label>
            <Link to="/certificates" className="text-[12px] text-primary-ink hover:underline">
              前往证书管理 →
            </Link>
          </div>
          {certsQ.isLoading ? (
            <p className="text-[12px] text-muted-foreground">正在加载证书列表…</p>
          ) : certs.length === 0 ? (
            <p className="text-[12px] text-muted-foreground">
              证书库暂无可用证书，请先前往「证书管理」上传/申请证书，或切换为「生成自签证书 / 粘贴 PEM」。
            </p>
          ) : (
            <Select
              value={certId ? String(certId) : ''}
              onChange={(v) => {
                form.setValue('tls.certId', v ? Number(v) : null, { shouldDirty: true })
                form.clearErrors('tls.certId')
              }}
              placeholder="请选择证书..."
              options={certs.map((c) => {
                const domainHint = c.domains.length > 0 ? c.domains[0] : '无域名'
                const suffix = c.needs_reentry ? ' [私钥需重新录入，不可选]' : ''
                return {
                  value: String(c.id),
                  label: `${c.name}（${domainHint} · 到期 ${formatCertDate(c.not_after)}）${suffix}`,
                  disabled: c.needs_reentry,
                }
              })}
              className="w-full"
            />
          )}
          {selectedCert && (
            <div
              className={cn(
                'flex flex-wrap items-center justify-between gap-2 rounded-[6px] border px-3 py-2 text-[12px]',
                isCertExpiringSoon(selectedCert.not_after)
                  ? 'border-warning-border bg-warning-soft text-warning'
                  : 'border-border bg-card text-foreground-secondary',
              )}
            >
              <div className="flex min-w-0 items-center gap-2">
                <ShieldCheck className="size-4 shrink-0" />
                <div className="min-w-0">
                  <div className="truncate font-semibold text-foreground">{selectedCert.name}</div>
                  {selectedCert.domains.length > 0 && (
                    <div className="tabular-mono truncate text-[11px] text-muted-foreground">
                      域名：{selectedCert.domains.join(', ')}
                    </div>
                  )}
                </div>
              </div>
              <Badge variant={isCertExpiringSoon(selectedCert.not_after) ? 'warning' : 'success'}>
                到期 {formatCertDate(selectedCert.not_after)}
              </Badge>
            </div>
          )}
          <p className="text-[11px] text-muted-foreground">
            绑定证书库后，证书续期或替换将自动同步下发到本入站，无需手动粘贴 PEM。
          </p>
          {tlsErrors?.certId?.message && (
            <p className="text-[12px] text-destructive">{tlsErrors.certId.message}</p>
          )}
        </div>
      ) : certMode === 'selfsigned' ? (
        <div className="flex flex-col gap-1.5 rounded-[6px] border border-border bg-muted p-3">
          <Label htmlFor="ib-anytls-sn">证书域名或 IP</Label>
          <div className="flex flex-wrap items-center gap-2">
            <Input
              id="ib-anytls-sn"
              className="tabular-mono min-w-[180px] flex-1"
              value={selfSignedHost}
              onChange={(e) => {
                form.setValue('tls.selfSignedHost', e.target.value, { shouldDirty: true })
                form.clearErrors('tls.selfSignedHost')
              }}
              placeholder="例如：example.com 或服务器 IP"
            />
            <Button
              variant="outline"
              size="sm"
              disabled={selfSignedMut.isPending}
              onClick={() => void handleGenSelfSigned()}
            >
              <RefreshCw className={selfSignedMut.isPending ? 'animate-spin' : ''} />
              {selfSignedMut.isPending ? '生成中…' : '生成自签证书'}
            </Button>
          </div>
          {tlsErrors?.selfSignedHost?.message && (
            <p className="text-[12px] text-destructive">{tlsErrors.selfSignedHost.message}</p>
          )}
          {certPem && keyPem ? (
            <p className="text-[12px] text-success">
              证书与私钥已填入表单（私钥仅保存在本次表单中，保存后不再回传）。
            </p>
          ) : (
            <p className="text-[12px] text-muted-foreground">
              生成有效期 10 年的 ECDSA P-256 自签证书并自动填入表单。
            </p>
          )}
          {tlsErrors?.certPem?.message && (
            <p className="text-[12px] text-destructive">{tlsErrors.certPem.message}</p>
          )}
          {tlsErrors?.keyPem?.message && (
            <p className="text-[12px] text-destructive">{tlsErrors.keyPem.message}</p>
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ib-cert-pem">证书链（PEM）</Label>
            <textarea
              id="ib-cert-pem"
              rows={4}
              value={certPem}
              onChange={(e) => form.setValue('tls.certPem', e.target.value, { shouldDirty: true })}
              placeholder={'-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
              className="w-full rounded-[6px] border border-border-strong bg-card px-2.5 py-2 font-mono text-[12px] leading-relaxed text-foreground outline-none transition-colors placeholder:text-muted-subtle focus:border-primary focus:ring-[3px] focus:ring-ring"
            />
            {tlsErrors?.certPem?.message && (
              <p className="text-[12px] text-destructive">{tlsErrors.certPem.message}</p>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ib-key-pem">
              私钥（key_pem{isEdit ? '，留空则保留原私钥' : ''}）
            </Label>
            <textarea
              id="ib-key-pem"
              rows={4}
              value={keyPem}
              onChange={(e) => form.setValue('tls.keyPem', e.target.value, { shouldDirty: true })}
              placeholder={
                isEdit
                  ? '留空则保留原私钥；更换证书时请粘贴对应私钥 PEM'
                  : '-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----'
              }
              className="w-full rounded-[6px] border border-border-strong bg-card px-2.5 py-2 font-mono text-[12px] leading-relaxed text-foreground outline-none transition-colors placeholder:text-muted-subtle focus:border-primary focus:ring-[3px] focus:ring-ring"
            />
            {isEdit && !tlsErrors?.keyPem?.message && (
              <span className="text-[12px] text-muted-foreground">
                后端不回传已保存的私钥，留空提交将保留原私钥不变。
              </span>
            )}
            {tlsErrors?.keyPem?.message && (
              <p className="text-[12px] text-destructive">{tlsErrors.keyPem.message}</p>
            )}
          </div>
        </div>
      )}

      <div className="flex flex-col gap-1.5 rounded-[6px] border border-border bg-muted/50 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Label htmlFor="ib-tls-server-name">服务器域名（选填）</Label>
          {wildcardDomains.length > 0 && (
            <span className="tabular-mono text-[11px] text-muted-foreground">
              {wildcardDomains[0]} → 输入子域名
            </span>
          )}
        </div>
        <Input
          id="ib-tls-server-name"
          className="tabular-mono"
          value={serverName}
          onChange={(e) => {
            form.setValue('tls.serverName', e.target.value, { shouldDirty: true })
            form.clearErrors('tls.serverName')
          }}
          placeholder={domainPlaceholder}
        />
        <p className="text-[11.5px] text-muted-foreground">
          客户端连接与 TLS SNI 使用的域名，需解析到该服务器
        </p>

        {wildcardDomains.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 pt-0.5 text-[11.5px]">
            {exactDomains.length > 0 && (
              <>
                <span className="text-muted-foreground">快捷填入：</span>
                {exactDomains.slice(0, 6).map((d) => (
                  <button
                    key={d}
                    type="button"
                    onClick={() => {
                      form.setValue('tls.serverName', d, { shouldDirty: true })
                      form.clearErrors('tls.serverName')
                    }}
                    className="tabular-mono cursor-pointer rounded-[5px] border border-border bg-card px-2 py-0.5 text-[11px] text-foreground transition-colors hover:border-primary hover:text-primary-ink"
                  >
                    {d}
                  </button>
                ))}
              </>
            )}
            <span className="text-muted-foreground">
              通配符 <code className="rounded bg-muted px-1 py-0.5">{wildcardDomains[0]}</code>{' '}
              支持任意一级子域（如{' '}
              <code className="rounded bg-muted px-1 py-0.5">hk.{wildcardDomains[0].slice(2)}</code>）
            </span>
          </div>
        )}

        {(tlsErrors?.serverName?.message || liveDomainError) && (
          <p className="text-[12px] text-destructive">
            {tlsErrors?.serverName?.message || liveDomainError}
          </p>
        )}

        {!serverName.trim() && onlyWildcard && (
          <div className="mt-0.5 flex items-start gap-2 rounded-[6px] border border-warning-border bg-warning-soft px-2.5 py-2 text-[12px] text-warning">
            <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
            <span>
              当前证书仅包含通配符域名（{wildcardDomains.join(', ')}），留空时客户端无法使用通配符作为
              SNI；建议填写具体一级子域名（如 hk.{wildcardDomains[0].slice(2)}）。
            </span>
          </div>
        )}
      </div>
    </div>
  )
}
