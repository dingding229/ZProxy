import { AlertTriangle } from 'lucide-react'
import type { SnellMode } from '@/api/types'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { SwitchRow } from '../SwitchRow'
import type { SectionProps } from '../types'
import { ShadowTLSSection } from './ShadowTLSSection'

export function SnellSection({ form }: SectionProps) {
  const version = form.watch('snell.version')
  const mode = form.watch('snell.mode')
  const obfs = form.watch('snell.obfs')
  const ipv6 = form.watch('snell.ipv6')
  const portRangeStart = form.watch('snell.portRangeStart')
  const portRangeEnd = form.watch('snell.portRangeEnd')
  const snellErrors = form.formState.errors.snell

  return (
    <>
      <div className="flex flex-col gap-1.5">
        <Label>Snell 版本</Label>
        <Select
          value={String(version)}
          onChange={(v) => form.setValue('snell.version', Number(v) as 4 | 5 | 6, { shouldDirty: true })}
          options={[
            { value: '6', label: 'v6（推荐）' },
            { value: '5', label: 'v5（兼容 v4）' },
            { value: '4', label: 'v4' },
          ]}
          className="w-full"
        />
      </div>

      {version === 6 ? (
        <div className="flex flex-col gap-1.5">
          <Label>传输模式（mode，仅 v6）</Label>
          <Select
            value={mode}
            onChange={(v) => form.setValue('snell.mode', v as SnellMode, { shouldDirty: true })}
            options={[
              { value: 'default', label: 'default（AES + 流量塑形）' },
              { value: 'unshaped', label: 'unshaped（关闭塑形，高吞吐）' },
              { value: 'unsafe-raw', label: 'unsafe-raw（明文，仅内网调试）' },
            ]}
            className="w-full"
          />
        </div>
      ) : (
        <div className="flex flex-col gap-1.5">
          <Label>混淆方式（obfs）</Label>
          <Select
            value={obfs}
            onChange={(v) => form.setValue('snell.obfs', v as 'off' | 'http' | 'tls', { shouldDirty: true })}
            options={[
              { value: 'off', label: '关闭（off）' },
              { value: 'http', label: 'HTTP' },
              { value: 'tls', label: 'TLS' },
            ]}
            className="w-full"
          />
        </div>
      )}

      {version === 6 && (
        <div className="flex items-center gap-2 rounded-[6px] border border-warning-border bg-warning-soft px-3 py-2 text-[12px] text-warning sm:col-span-2">
          <AlertTriangle className="size-4 shrink-0" />
          <span>v6 不兼容 v4/v5 客户端，客户端须显式选择 version=6 及相同 mode。</span>
        </div>
      )}

      {version === 6 && (
        <div className="flex flex-col gap-1.5 sm:col-span-2">
          <Label>混淆方式（obfs）</Label>
          <Select
            value={obfs}
            onChange={(v) => form.setValue('snell.obfs', v as 'off' | 'http' | 'tls', { shouldDirty: true })}
            options={[
              { value: 'off', label: '关闭（off，v6 推荐）' },
              { value: 'http', label: 'HTTP' },
              { value: 'tls', label: 'TLS' },
            ]}
            className="w-full"
          />
        </div>
      )}

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ib-snell-pstart">端口范围起始</Label>
        <Input
          id="ib-snell-pstart"
          type="number"
          min={1}
          max={65535}
          className="tabular-mono"
          value={portRangeStart}
          onChange={(e) => form.setValue('snell.portRangeStart', e.target.value, { shouldDirty: true })}
          placeholder="30000"
        />
        {snellErrors?.portRangeStart?.message && (
          <p className="text-[12px] text-destructive">{snellErrors.portRangeStart.message}</p>
        )}
      </div>

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ib-snell-pend">端口范围结束</Label>
        <Input
          id="ib-snell-pend"
          type="number"
          min={1}
          max={65535}
          className="tabular-mono"
          value={portRangeEnd}
          onChange={(e) => form.setValue('snell.portRangeEnd', e.target.value, { shouldDirty: true })}
          placeholder="30100"
        />
        {snellErrors?.portRangeEnd?.message ? (
          <p className="text-[12px] text-destructive">{snellErrors.portRangeEnd.message}</p>
        ) : (
          <span className="text-[12px] text-muted-foreground">每名授权用户在该范围内分配一个独占端口</span>
        )}
      </div>

      <div className="sm:col-span-2">
        <SwitchRow
          title="启用 IPv6 监听"
          checked={ipv6}
          onChange={(v) => form.setValue('snell.ipv6', v, { shouldDirty: true })}
        />
      </div>

      <ShadowTLSSection
        form={form}
        onToggle={(enabled) => {
          if (enabled && form.getValues('snell.obfs') !== 'off') {
            form.setValue('snell.obfs', 'off')
          }
        }}
      />
    </>
  )
}
