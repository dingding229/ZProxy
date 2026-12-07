import { useState, type ReactNode } from 'react'
import { Radar, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { useGenerateRealityKeypair } from '@/api/inbounds'
import { ApiError } from '@/api/http'
import { Button } from '@/components/ui/button'
import { CopyButton } from '@/components/ui/copy-button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { MaskedSecret } from '@/components/ui/masked-secret'
import type { SectionProps } from '../types'
import { RealityProbeDialog } from './RealityProbeDialog'

export function RealitySecuritySection({
  form,
  isEdit,
  slotAfterShortIds,
}: SectionProps & { slotAfterShortIds?: ReactNode }) {
  const [probeOpen, setProbeOpen] = useState(false)
  const keypairMut = useGenerateRealityKeypair()
  const nodeId = form.watch('nodeId')
  const dest = form.watch('reality.dest')
  const serverNames = form.watch('reality.serverNames')
  const shortIds = form.watch('reality.shortIds')
  const privateKey = form.watch('reality.privateKey')
  const publicKey = form.watch('reality.publicKey')
  const realityErrors = form.formState.errors.reality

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
    </>
  )
}
