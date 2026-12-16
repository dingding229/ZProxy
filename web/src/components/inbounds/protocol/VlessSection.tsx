import { useMemo, useState } from 'react'
import { KeyRound } from 'lucide-react'
import { toast } from 'sonner'
import { useGenerateVlessEncKeypair, useNodeInbounds } from '@/api/inbounds'
import { ApiError } from '@/api/http'
import { getInboundDisplayName } from '@/lib/protocols'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { SwitchRow } from '../SwitchRow'
import { TlsSecuritySection } from '../security/TlsSecuritySection'
import { RealitySecuritySection } from '../security/RealitySecuritySection'
import type { SectionProps } from '../types'

const ENC_MODE_OPTIONS = [
  { value: 'x25519', label: 'X25519' },
  { value: 'mlkem768', label: 'ML-KEM-768（后量子）' },
]

export function VlessSection({ form, isEdit }: SectionProps) {
  const nodeId = form.watch('nodeId')
  const transport = form.watch('transport')
  const security = form.watch('security')
  const flow = form.watch('vless.flow')
  const decryption = form.watch('vless.decryption')
  const udp = form.watch('vless.udp')
  const xhttpSplit = form.watch('xhttpSplit')
  const vlessErrors = form.formState.errors.vless
  const splitErrors = form.formState.errors.xhttpSplit

  const [encMode, setEncMode] = useState<'x25519' | 'mlkem768'>('x25519')
  const genEncMut = useGenerateVlessEncKeypair()

  const allowVision = transport === 'tcp' && (security === 'tls' || security === 'reality')
  const effectiveFlow = allowVision ? flow : ''
  const allowEnc = (transport === 'tcp' || transport === 'xhttp') && security === 'none' && !effectiveFlow
  const allowXhttpSplit = transport === 'xhttp' && security === 'none'
  const encActive = Boolean(decryption && decryption.trim() && decryption.trim() !== 'none')

  const nodeInboundsQ = useNodeInbounds(nodeId, { enabled: allowXhttpSplit && nodeId > 0 })
  const realityDownloadCandidates = useMemo(() => {
    const list = nodeInboundsQ.data?.inbounds ?? []
    return list.filter((ib) => {
      if (ib.protocol !== 'vless') return false
      const tr = (ib.settings?.transport as Record<string, unknown> | undefined) ?? {}
      const sec = (ib.settings?.security as Record<string, unknown> | undefined) ?? {}
      return tr.type === 'tcp' && sec.type === 'reality'
    })
  }, [nodeInboundsQ.data?.inbounds])

  const handleGenerateEnc = async () => {
    try {
      const res = await genEncMut.mutateAsync(encMode)
      form.setValue('vless.decryption', res.decryption, { shouldDirty: true })
      form.clearErrors('vless.decryption')
      toast.success(`已生成 VLESS Encryption 密钥对（${res.mode}）`)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '生成 VLESS Encryption 密钥对失败')
    }
  }

  const flowField = allowVision ? (
    <div className={security === 'reality' ? 'flex flex-col gap-1.5' : 'flex flex-col gap-1.5 sm:col-span-2'}>
      <Label>流控（Flow）</Label>
      <Select
        value={flow || 'none'}
        onChange={(v) => form.setValue('vless.flow', v === 'xtls-rprx-vision' ? 'xtls-rprx-vision' : '', { shouldDirty: true })}
        options={[
          { value: 'none', label: '无' },
          { value: 'xtls-rprx-vision', label: 'xtls-rprx-vision（Vision）' },
        ]}
        className="w-full"
      />
      {vlessErrors?.flow?.message && (
        <p className="text-[12px] text-destructive">{vlessErrors.flow.message}</p>
      )}
    </div>
  ) : null

  return (
    <>
      {security === 'tls' && <TlsSecuritySection form={form} isEdit={isEdit} />}
      {security === 'reality' && (
        <RealitySecuritySection form={form} isEdit={isEdit} slotAfterShortIds={flowField} />
      )}
      {security !== 'reality' && flowField}

      {allowEnc && (
        <div className="flex flex-col gap-2 rounded-[8px] border border-border bg-muted/40 p-3 sm:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <Label htmlFor="ib-vless-decryption">VLESS Encryption（decryption，可选）</Label>
              <p className="text-[11px] text-muted-foreground">
                明文传输下的协议层端到端加密；填 <code className="tabular-mono">none</code> 表示不启用。客户端加密串将由服务端自动派生。
              </p>
            </div>
            <div className="flex items-center gap-1.5">
              <Select
                value={encMode}
                onChange={(v) => setEncMode(v === 'mlkem768' ? 'mlkem768' : 'x25519')}
                options={ENC_MODE_OPTIONS}
                className="w-36"
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={genEncMut.isPending}
                onClick={() => void handleGenerateEnc()}
              >
                <KeyRound className="size-3.5" />
                {genEncMut.isPending ? '生成中…' : '生成密钥对'}
              </Button>
              {encActive && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => form.setValue('vless.decryption', 'none', { shouldDirty: true })}
                >
                  清除
                </Button>
              )}
            </div>
          </div>
          <textarea
            id="ib-vless-decryption"
            rows={2}
            className="w-full rounded-[6px] border border-border-strong bg-card px-2.5 py-2 font-mono text-[12px] leading-relaxed text-foreground outline-none transition-colors placeholder:text-muted-subtle focus:border-primary focus:ring-[3px] focus:ring-ring"
            value={decryption}
            onChange={(e) => form.setValue('vless.decryption', e.target.value, { shouldDirty: true })}
            placeholder="none"
          />
          {vlessErrors?.decryption?.message && (
            <p className="text-[12px] text-destructive">{vlessErrors.decryption.message}</p>
          )}
        </div>
      )}

      {allowXhttpSplit && (
        <div className="flex flex-col gap-3 rounded-[8px] border border-border bg-muted/40 p-3 sm:col-span-2">
          <SwitchRow
            title="启用上下行分离（XHTTP Split）"
            description="上行经 CDN 回源到本 XHTTP 入站，下行直连同服务器的 VLESS TCP + REALITY 入站"
            checked={xhttpSplit.enabled}
            onChange={(v) => {
              form.setValue('xhttpSplit.enabled', v, { shouldDirty: true })
              if (!v) form.clearErrors('xhttpSplit')
            }}
          />

          {xhttpSplit.enabled && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5 sm:col-span-2">
                <Label>下行 REALITY 入站（同服务器 VLESS + TCP + REALITY）</Label>
                {nodeInboundsQ.isLoading ? (
                  <p className="text-[12px] text-muted-foreground">正在加载同服务器入站…</p>
                ) : realityDownloadCandidates.length === 0 ? (
                  <p className="text-[12px] text-warning">
                    当前服务器暂无可用的 VLESS（TCP + REALITY）入站，请先在该服务器创建一个作为下行入站。
                  </p>
                ) : (
                  <Select
                    value={xhttpSplit.downloadInboundId ? String(xhttpSplit.downloadInboundId) : ''}
                    onChange={(v) => {
                      form.setValue('xhttpSplit.downloadInboundId', v ? Number(v) : null, { shouldDirty: true })
                      form.clearErrors('xhttpSplit.downloadInboundId')
                    }}
                    placeholder="请选择下行 REALITY 入站..."
                    options={realityDownloadCandidates.map((ib) => ({
                      value: String(ib.id),
                      label: `${getInboundDisplayName(ib)}（:${ib.port}${ib.enabled ? '' : ' · 已停用'}）`,
                    }))}
                    className="w-full"
                  />
                )}
                {splitErrors?.downloadInboundId?.message && (
                  <p className="text-[12px] text-destructive">
                    {splitErrors.downloadInboundId.message}
                  </p>
                )}
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ib-xhttp-cdn-host">CDN 域名 / IP（cdn_host）</Label>
                <Input
                  id="ib-xhttp-cdn-host"
                  className="tabular-mono"
                  value={xhttpSplit.cdnHost}
                  onChange={(e) => {
                    form.setValue('xhttpSplit.cdnHost', e.target.value, { shouldDirty: true })
                    form.clearErrors('xhttpSplit.cdnHost')
                  }}
                  placeholder="cdn.example.com"
                />
                {splitErrors?.cdnHost?.message && (
                  <p className="text-[12px] text-destructive">{splitErrors.cdnHost.message}</p>
                )}
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ib-xhttp-cdn-port">CDN 端口（cdn_port）</Label>
                <Input
                  id="ib-xhttp-cdn-port"
                  type="number"
                  min={1}
                  max={65535}
                  className="tabular-mono"
                  value={xhttpSplit.cdnPort}
                  onChange={(e) => {
                    form.setValue('xhttpSplit.cdnPort', e.target.value, { shouldDirty: true })
                    form.clearErrors('xhttpSplit.cdnPort')
                  }}
                  placeholder="443"
                />
                {splitErrors?.cdnPort?.message && (
                  <p className="text-[12px] text-destructive">{splitErrors.cdnPort.message}</p>
                )}
              </div>

              <div className="flex flex-col gap-1.5 sm:col-span-2">
                <Label htmlFor="ib-xhttp-dl-host">下行地址（download_host，可选）</Label>
                <Input
                  id="ib-xhttp-dl-host"
                  className="tabular-mono"
                  value={xhttpSplit.downloadHost}
                  onChange={(e) => {
                    form.setValue('xhttpSplit.downloadHost', e.target.value, { shouldDirty: true })
                    form.clearErrors('xhttpSplit.downloadHost')
                  }}
                  placeholder="留空默认使用服务器公网地址"
                />
                {splitErrors?.downloadHost?.message && (
                  <p className="text-[12px] text-destructive">{splitErrors.downloadHost.message}</p>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      <div className="sm:col-span-2">
        <SwitchRow
          title="启用 UDP 转发"
          checked={udp}
          onChange={(v) => form.setValue('vless.udp', v, { shouldDirty: true })}
        />
      </div>
    </>
  )
}
