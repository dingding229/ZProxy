import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import type { SectionProps } from '../types'

export function GrpcTransportSection({ form }: SectionProps) {
  const serviceName = form.watch('transportConfig.serviceName')
  const trErrors = form.formState.errors.transportConfig

  return (
    <div className="flex flex-col gap-1.5 sm:col-span-2">
      <Label htmlFor="ib-grpc-svc">gRPC 服务名</Label>
      <Input
        id="ib-grpc-svc"
        className="tabular-mono"
        value={serviceName}
        onChange={(e) => form.setValue('transportConfig.serviceName', e.target.value, { shouldDirty: true })}
        placeholder="例如：grpc_service"
      />
      {trErrors?.serviceName?.message && (
        <p className="text-[12px] text-destructive">{trErrors.serviceName.message}</p>
      )}
    </div>
  )
}
