import { useState } from 'react'
import { ChevronDown, ChevronRight } from 'lucide-react'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import type { SectionProps } from '../types'

const XHTTP_MODE_OPTIONS = [
  { value: 'auto', label: 'auto（自动，推荐）' },
  { value: 'packet-up', label: 'packet-up' },
  { value: 'stream-up', label: 'stream-up' },
  { value: 'stream-one', label: 'stream-one' },
]

export function XhttpTransportSection({ form }: SectionProps) {
  const path = form.watch('transportConfig.path')
  const host = form.watch('transportConfig.host')
  const mode = form.watch('transportConfig.mode')
  const extra = form.watch('transportConfig.extra')
  const trErrors = form.formState.errors.transportConfig
  const [extraOpen, setExtraOpen] = useState(() => Boolean(extra && extra.trim()))

  return (
    <>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ib-xhttp-path">XHTTP 路径（path）</Label>
        <Input
          id="ib-xhttp-path"
          className="tabular-mono"
          value={path}
          onChange={(e) => form.setValue('transportConfig.path', e.target.value, { shouldDirty: true })}
          placeholder="/"
        />
        {trErrors?.path?.message && (
          <p className="text-[12px] text-destructive">{trErrors.path.message}</p>
        )}
      </div>

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ib-xhttp-host">XHTTP Host（可选）</Label>
        <Input
          id="ib-xhttp-host"
          className="tabular-mono"
          value={host}
          onChange={(e) => form.setValue('transportConfig.host', e.target.value, { shouldDirty: true })}
          placeholder="cdn.example.com"
        />
        {trErrors?.host?.message && (
          <p className="text-[12px] text-destructive">{trErrors.host.message}</p>
        )}
      </div>

      <div className="flex flex-col gap-1.5 sm:col-span-2">
        <Label>传输模式（mode）</Label>
        <Select
          value={mode || 'auto'}
          onChange={(v) => form.setValue('transportConfig.mode', v, { shouldDirty: true })}
          options={XHTTP_MODE_OPTIONS}
          className="w-full"
        />
        {trErrors?.mode?.message && (
          <p className="text-[12px] text-destructive">{trErrors.mode.message}</p>
        )}
      </div>

      <div className="flex flex-col gap-1.5 sm:col-span-2">
        <button
          type="button"
          onClick={() => setExtraOpen((v) => !v)}
          className="flex w-fit items-center gap-1 text-[12px] font-medium text-muted-foreground hover:text-foreground"
        >
          {extraOpen ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
          高级选项：extra 扩展 JSON（可选）
        </button>
        {(extraOpen || Boolean(trErrors?.extra?.message)) && (
          <div className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/40 p-3">
            <textarea
              id="ib-xhttp-extra"
              rows={4}
              className="w-full rounded-[6px] border border-border-strong bg-card px-2.5 py-2 font-mono text-[12px] leading-relaxed text-foreground outline-none transition-colors placeholder:text-muted-subtle focus:border-primary focus:ring-[3px] focus:ring-ring"
              value={extra}
              onChange={(e) => form.setValue('transportConfig.extra', e.target.value, { shouldDirty: true })}
              placeholder={'{\n  "scMaxEachPostBytes": 1000000\n}'}
            />
            <p className="text-[11px] text-muted-foreground">
              填写合法的 JSON 对象；不可包含客户端专用字段 <code className="tabular-mono">downloadSettings</code>（上下行分离请使用下方专用配置）。
            </p>
            {trErrors?.extra?.message && (
              <p className="text-[12px] text-destructive">{trErrors.extra.message}</p>
            )}
          </div>
        )}
      </div>
    </>
  )
}
