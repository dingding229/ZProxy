import { useMemo, useState, type ReactNode } from 'react'
import { Link } from '@tanstack/react-router'
import { Info, Radar, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { useCertificates } from '@/api/certificates'
import { useGenerateRealityKeypair } from '@/api/inbounds'
import { ApiError } from '@/api/http'
import { Button } from '@/components/ui/button'
import { CopyButton } from '@/components/ui/copy-button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { MaskedSecret } from '@/components/ui/masked-secret'
import { Select } from '@/components/ui/select'
import { cn } from '@/lib/utils'
import type { SectionProps } from '../types'
import { RealityProbeDialog } from './RealityProbeDialog'

function parseDomainList(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean)
}

export function RealitySecuritySection({
  form,
  isEdit,
  slotAfterShortIds,
}: SectionProps & { slotAfterShortIds?: ReactNode }) {
  const [probeOpen, setProbeOpen] = useState(false)
  const keypairMut = useGenerateRealityKeypair()
  const nodeId = form.watch('nodeId')
  const mode = form.watch('reality.mode')
  const certId = form.watch('reality.certId')
  const dest = form.watch('reality.dest')
  const serverNames = form.watch('reality.serverNames')
  const shortIds = form.watch('reality.shortIds')
  const privateKey = form.watch('reality.privateKey')
  const publicKey = form.watch('reality.publicKey')
  const realityErrors = form.formState.errors.reality

  const certsQ = useCertificates({ enabled: mode === 'self' })
  const certs = useMemo(() => certsQ.data ?? [], [certsQ.data])
  const selectedCert = useMemo(
    () => (certId ? certs.find((c) => c.id === certId) ?? null : null),
    [certs, certId],
  )

  const selectableDomains = useMemo(() => {
    if (!selectedCert) return []
    return selectedCert.domains.filter((d) => !d.startsWith('*.'))
  }, [selectedCert])

  const hasWildcard = useMemo(
    () => Boolean(selectedCert?.domains.some((d) => d.startsWith('*.'))),
    [selectedCert],
  )

  const activeServerNames = useMemo(() => parseDomainList(serverNames), [serverNames])

  const handleModeChange = (nextMode: 'other' | 'self') => {
    if (nextMode === mode) return
    form.setValue('reality.mode', nextMode, { shouldDirty: true })
    if (nextMode === 'self') {
      form.clearErrors('reality.dest')
    } else {
      form.setValue('reality.certId', null, { shouldDirty: true })
      form.clearErrors('reality.certId')
      if (!form.getValues('reality.dest').trim()) {
        form.setValue('reality.dest', 'www.microsoft.com:443', { shouldDirty: true })
      }
    }
  }

  const handleSelectCert = (nextCertIdStr: string) => {
    const id = Number(nextCertIdStr)
    if (!Number.isInteger(id) || id <= 0) {
      form.setValue('reality.certId', null, { shouldDirty: true })
      return
    }
    form.setValue('reality.certId', id, { shouldDirty: true })
    form.clearErrors(['reality.certId', 'reality.serverNames'])
    const c = certs.find((item) => item.id === id)
    if (c && c.domains.length > 0) {
      const concrete = c.domains.filter((d) => !d.startsWith('*.'))
      if (concrete.length > 0) {
        form.setValue('reality.serverNames', concrete.join(', '), { shouldDirty: true })
      } else {
        // 纯通配符证书 *.example.com：给出示例子域名供用户修改
        const firstWild = c.domains[0]
        form.setValue('reality.serverNames', firstWild.replace(/^\*\./, 'www.'), { shouldDirty: true })
      }
    }
  }

  const toggleCertDomain = (domain: string) => {
    const cur = parseDomainList(form.getValues('reality.serverNames'))
    const exists = cur.includes(domain)
    const next = exists ? cur.filter((d) => d !== domain) : [...cur, domain]
    form.setValue('reality.serverNames', next.join(', '), { shouldDirty: true })
    form.clearErrors('reality.serverNames')
  }

  const handleGenKeypair = async () => {
    try {
      const kp = await keypairMut.mutateAsync()
      form.setValue('reality.privateKey', kp.private_key, { shouldDirty: true })
      form.setValue('reality.publicKey', kp.public_key)
      form.clearErrors('reality.privateKey')
      toast.success('已生成新的 X25519 密钥对')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '生成密钥对失败')
    }
  }

  return (
    <>
      <div className="flex flex-col gap-1.5 sm:col-span-2">
        <Label>目标网站模式</Label>
        <div className="inline-flex max-w-full flex-wrap rounded-[7px] border border-border bg-muted/60 p-0.5">
          <button
            type="button"
            onClick={() => handleModeChange('other')}
            className={cn(
              'rounded-[5px] px-3 py-1 text-[12.5px] font-medium transition-colors cursor-pointer',
              mode === 'other'
                ? 'bg-card text-foreground shadow-xs'
                : 'text-muted-foreground hover:text-foreground',
            )}
          >
            偷别人（默认）
          </button>
          <button
            type="button"
            onClick={() => handleModeChange('self')}
            className={cn(
              'rounded-[5px] px-3 py-1 text-[12.5px] font-medium transition-colors cursor-pointer',
              mode === 'self'
                ? 'bg-card text-foreground shadow-xs'
                : 'text-muted-foreground hover:text-foreground',
            )}
          >
            偷自己（本机诱饵站点）
          </button>
        </div>
      </div>

      {mode === 'self' ? (
        <>
          <div className="flex flex-col gap-1.5 sm:col-span-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Label>选择证书（来自证书管理）</Label>
              <Link
                to="/certificates"
                className="text-[12px] font-medium text-primary-ink hover:underline"
              >
                去证书管理签发/上传
              </Link>
            </div>
            <Select
              value={certId ? String(certId) : ''}
              onChange={handleSelectCert}
              placeholder={certsQ.isLoading ? '加载证书列表...' : '选择一张有效证书'}
              options={certs.map((c) => {
                const expired = c.not_after > 0 && c.not_after * 1000 < Date.now()
                const domainSummary = c.domains.slice(0, 2).join(', ')
                return {
                  value: String(c.id),
                  label: `${c.name}${domainSummary ? ` (${domainSummary})` : ''}`,
                  disabled: expired || c.needs_reentry,
                  badge: expired ? '已过期' : c.needs_reentry ? '需重录' : c.expiring_soon ? '即将过期' : undefined,
                }
              })}
              className="w-full"
            />
            {realityErrors?.certId?.message && (
              <p className="text-[12px] text-destructive">{realityErrors.certId.message}</p>
            )}
            <div className="flex items-start gap-2 rounded-[7px] border border-info-border bg-info-soft px-3 py-2 text-[12px] text-info">
              <Info className="mt-0.5 size-3.5 shrink-0" />
              <span>
                域名需解析到本节点，Agent 会在回环地址启动内置 TLS 1.3 + H2 诱饵站点（不对外暴露端口），证书到期续签后自动重新下发。
              </span>
            </div>
          </div>

          <div className="flex flex-col gap-1.5 sm:col-span-2">
            <Label htmlFor="ib-sni">允许的 SNI（必须被所选证书覆盖）</Label>
            {selectableDomains.length > 0 && (
              <div className="flex flex-wrap gap-2 py-0.5">
                {selectableDomains.map((dom) => {
                  const checked = activeServerNames.includes(dom)
                  return (
                    <label
                      key={dom}
                      className={cn(
                        'inline-flex cursor-pointer items-center gap-1.5 rounded-[6px] border px-2.5 py-1 text-[12px] tabular-mono transition-colors',
                        checked
                          ? 'border-primary/50 bg-primary-soft text-primary-ink'
                          : 'border-border bg-muted/40 text-foreground-secondary hover:bg-muted',
                      )}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleCertDomain(dom)}
                        className="size-3.5"
                      />
                      <span className="break-all">{dom}</span>
                    </label>
                  )
                })}
              </div>
            )}
            <Input
              id="ib-sni"
              className="tabular-mono"
              value={serverNames}
              onChange={(e) => form.setValue('reality.serverNames', e.target.value)}
              placeholder={
                hasWildcard
                  ? '通配符证书可填写具体子域名，如 www.example.com（逗号分隔）'
                  : '选择证书后自动填入，或手动逗号分隔'
              }
            />
            {realityErrors?.serverNames?.message && (
              <p className="text-[12px] text-destructive">{realityErrors.serverNames.message}</p>
            )}
          </div>
        </>
      ) : (
        <>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ib-dest">回落目标网站</Label>
            <div className="flex items-center gap-1.5">
              <Input
                id="ib-dest"
                className="tabular-mono min-w-0 flex-1"
                value={dest}
                onChange={(e) => form.setValue('reality.dest', e.target.value)}
                placeholder="www.microsoft.com:443"
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setProbeOpen(true)}
                title="从节点实测候选伪装目标"
              >
                <Radar className="size-3.5" />
                检测
              </Button>
            </div>
            {realityErrors?.dest?.message && (
              <p className="text-[12px] text-destructive">{realityErrors.dest.message}</p>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ib-sni">允许的 SNI（逗号分隔）</Label>
            <Input
              id="ib-sni"
              className="tabular-mono"
              value={serverNames}
              onChange={(e) => form.setValue('reality.serverNames', e.target.value)}
              placeholder="www.microsoft.com, cdn.microsoft.com"
            />
            {realityErrors?.serverNames?.message && (
              <p className="text-[12px] text-destructive">{realityErrors.serverNames.message}</p>
            )}
          </div>
        </>
      )}

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ib-sid">ShortIDs（0–16 位偶数 hex，逗号分隔）</Label>
        <Input
          id="ib-sid"
          className="tabular-mono"
          value={shortIds}
          onChange={(e) => form.setValue('reality.shortIds', e.target.value)}
          placeholder="留空默认空串，最多 8 个"
        />
        {realityErrors?.shortIds?.message && (
          <p className="text-[12px] text-destructive">{realityErrors.shortIds.message}</p>
        )}
      </div>

      {slotAfterShortIds}

      <div className="flex flex-col gap-2 sm:col-span-2">
        <div className="flex items-center justify-between gap-2">
          <Label>X25519 密钥对</Label>
          <Button
            variant="outline"
            size="sm"
            onClick={() => void handleGenKeypair()}
            disabled={keypairMut.isPending}
          >
            <RefreshCw className={keypairMut.isPending ? 'animate-spin' : ''} />
            {keypairMut.isPending ? '生成中...' : '生成密钥对'}
          </Button>
        </div>

        {isEdit && privateKey ? (
          <MaskedSecret label="私钥（仅编辑态可见）" value={privateKey} />
        ) : (
          <Input
            className="tabular-mono"
            value={privateKey}
            onChange={(e) => form.setValue('reality.privateKey', e.target.value)}
            placeholder="点击右上角「生成密钥对」自动填充"
          />
        )}
        {realityErrors?.privateKey?.message && (
          <p className="text-[12px] text-destructive">{realityErrors.privateKey.message}</p>
        )}

        {publicKey && (
          <div className="flex items-center justify-between gap-2.5 rounded-[6px] border border-border bg-muted px-3 py-2">
            <div className="min-w-0">
              <div className="text-[11px] text-muted-foreground">公钥（供客户端配置）</div>
              <div className="tabular-mono mt-0.5 truncate text-[12px] text-foreground">
                {publicKey}
              </div>
            </div>
            <CopyButton value={publicKey} label="Reality 公钥" variant="ghost" size="xs" />
          </div>
        )}
      </div>

      {mode === 'other' && (
        <RealityProbeDialog
          open={probeOpen}
          onOpenChange={setProbeOpen}
          defaultNodeId={nodeId > 0 ? nodeId : undefined}
          currentDest={dest}
          onSelectTarget={(target, domain) => {
            form.setValue('reality.dest', target, { shouldDirty: true })
            form.setValue('reality.serverNames', domain, { shouldDirty: true })
            form.clearErrors(['reality.dest', 'reality.serverNames'])
          }}
        />
      )}
    </>
  )
}
