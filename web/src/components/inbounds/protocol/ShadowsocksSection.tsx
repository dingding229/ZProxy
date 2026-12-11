import type { ShadowsocksMethod } from '@/api/types'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { SwitchRow } from '../SwitchRow'
import type { SectionProps } from '../types'
import { ShadowTLSSection } from './ShadowTLSSection'

export function ShadowsocksSection({ form }: SectionProps) {
  const method = form.watch('shadowsocks.method')
  const udp = form.watch('shadowsocks.udp')
  const ssErrors = form.formState.errors.shadowsocks

  return (
    <>
      <div className="flex flex-col gap-1.5 sm:col-span-2">
        <Label>加密方式（AEAD）</Label>
        <Select
          value={method}
          onChange={(v) => form.setValue('shadowsocks.method', v as ShadowsocksMethod, { shouldDirty: true })}
          options={[
            { value: 'aes-128-gcm', label: 'aes-128-gcm' },
            { value: 'aes-256-gcm', label: 'aes-256-gcm' },
            { value: 'chacha20-ietf-poly1305', label: 'chacha20-ietf-poly1305' },
          ]}
          className="w-full"
        />
        {ssErrors?.method?.message && (
          <p className="text-[12px] text-destructive">{ssErrors.method.message}</p>
        )}
      </div>

      <div className="sm:col-span-2">
        <SwitchRow
          title="启用 UDP 转发"
          checked={udp}
          onChange={(v) => form.setValue('shadowsocks.udp', v, { shouldDirty: true })}
        />
      </div>

      <ShadowTLSSection form={form} />
    </>
  )
}
