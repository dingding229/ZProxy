import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import type { SectionProps } from '../types'

export function WsTransportSection({ form }: SectionProps) {
  const path = form.watch('transportConfig.path')
  const host = form.watch('transportConfig.host')
  const trErrors = form.formState.errors.transportConfig

  return (
    <>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ib-ws-path">WebSocket 路径（path）</Label>
        <Input
          id="ib-ws-path"
          className="tabular-mono"
          value={path}
          onChange={(e) => form.setValue('transportConfig.path', e.target.value, { shouldDirty: true })}
          placeholder="/ws"
        />
        {trErrors?.path?.message && (
          <p className="text-[12px] text-destructive">{trErrors.path.message}</p>
        )}
      </div>

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ib-ws-host">WebSocket Host（可选）</Label>
        <Input
          id="ib-ws-host"
          className="tabular-mono"
          value={host}
          onChange={(e) => form.setValue('transportConfig.host', e.target.value, { shouldDirty: true })}
          placeholder="cdn.example.com"
        />
        {trErrors?.host?.message && (
          <p className="text-[12px] text-destructive">{trErrors.host.message}</p>
        )}
      </div>
    </>
  )
}
