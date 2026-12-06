import { RefreshCw, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { useGenerateTLSSelfSigned } from '@/api/inbounds'
import { ApiError } from '@/api/http'
import { formatCertDate, isCertExpiringSoon } from '@/lib/protocols'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { SegmentedControl } from '@/components/ui/tabs'
import type { SectionProps } from '../types'

export function TlsSecuritySection({ form, isEdit }: SectionProps) {
  const selfSignedMut = useGenerateTLSSelfSigned()
  const certMode = form.watch('tls.certMode')
  const serverName = form.watch('tls.serverName')
  const certPem = form.watch('tls.certPem')
  const keyPem = form.watch('tls.keyPem')
  const certInfo = form.watch('tls.certInfo')
  const tlsErrors = form.formState.errors.tls

  const handleGenSelfSigned = async () => {
    const sn = serverName.trim()
    if (!sn) {
      form.setError('tls.serverName', { message: '请输入域名或 IP 地址' })
      return
    }
    try {
      const res = await selfSignedMut.mutateAsync(sn)
      form.setValue('tls.certPem', res.cert_pem, { shouldDirty: true })
      form.setValue('tls.keyPem', res.key_pem, { shouldDirty: true })
      form.setValue('tls.certInfo', res.cert_info ?? null)
      form.clearErrors(['tls.serverName', 'tls.certPem', 'tls.keyPem'])
      toast.success(`已为 ${sn} 生成自签证书`)
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : '生成自签证书失败'
      form.setError('tls.serverName', { message: msg })
      toast.error(msg)
    }
  }

  return (
    <div className="flex flex-col gap-2.5 sm:col-span-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Label>TLS 证书配置</Label>
        <SegmentedControl
          value={certMode}
          onChange={(v) => form.setValue('tls.certMode', v)}
          items={[
            { value: 'selfsigned', label: '生成自签证书' },
            { value: 'paste', label: '粘贴证书' },
          ]}
        />
      </div>

      {certInfo && (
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

      {certMode === 'selfsigned' ? (
        <div className="flex flex-col gap-1.5 rounded-[6px] border border-border bg-muted p-3">
          <Label htmlFor="ib-anytls-sn">证书域名或 IP（server_name）</Label>
          <div className="flex flex-wrap items-center gap-2">
            <Input
              id="ib-anytls-sn"
              className="tabular-mono min-w-[180px] flex-1"
              value={serverName}
              onChange={(e) => form.setValue('tls.serverName', e.target.value)}
              placeholder="例如：example.com 或节点 IP"
            />
            <Button
              variant="outline"
              size="sm"
              disabled={selfSignedMut.isPending}
              onClick={() => void handleGenSelfSigned()}
            >
              <RefreshCw className={selfSignedMut.isPending ? 'animate-spin' : ''} />
              {selfSignedMut.isPending ? '生成中...' : '生成自签证书'}
            </Button>
          </div>
          {tlsErrors?.serverName?.message && (
            <p className="text-[12px] text-destructive">{tlsErrors.serverName.message}</p>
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
            <Label htmlFor="ib-cert-pem">证书链（cert_pem）</Label>
            <textarea
              id="ib-cert-pem"
              rows={4}
              value={certPem}
              onChange={(e) => form.setValue('tls.certPem', e.target.value)}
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
              onChange={(e) => form.setValue('tls.keyPem', e.target.value)}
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
    </div>
  )
}
