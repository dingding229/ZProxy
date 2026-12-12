import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { toast } from 'sonner'
import { useCreateNode, type CreateNodeResponse } from '@/api/nodes'
import { ApiError } from '@/api/http'
import { zodResolver } from '@/lib/form'
import { useModalDirty } from '@/lib/useDirtyForm'
import { isValidNodeAddress, NODE_ADDRESS_ERROR } from '@/lib/nodeAddress'
import { Dialog } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { TokenReveal } from './TokenReveal'
import { NodeQuotaFields } from './nodes/NodeQuotaFields'
import { NodeRegionSelect } from './nodes/NodeRegionSelect'
import {
  defaultQuotaFormState,
  quotaFormToPatch,
  type NodeQuotaFormState,
} from './nodes/nodeQuotaForm'

const schema = z.object({
  name: z.string().trim().min(1, '请输入节点名称').max(64, '名称过长'),
  address: z
    .string()
    .trim()
    .max(255, '地址过长')
    .refine((v) => !v || isValidNodeAddress(v), NODE_ADDRESS_ERROR),
})

type FormValues = z.infer<typeof schema>

export function CreateNodeDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const [created, setCreated] = useState<CreateNodeResponse | null>(null)
  const [countryCode, setCountryCode] = useState('')
  const [quotaForm, setQuotaForm] = useState<NodeQuotaFormState>(() => defaultQuotaFormState())
  const createNode = useCreateNode()
  const {
    register,
    handleSubmit,
    reset,
    formState: { errors, isDirty },
  } = useForm<FormValues>({ resolver: zodResolver(schema) })

  const { dirty: extraDirty } = useModalDirty(open && !created, { countryCode, quotaForm })

  const handleClose = (next: boolean) => {
    if (!next) {
      setCreated(null)
      setCountryCode('')
      setQuotaForm(defaultQuotaFormState())
      reset()
    }
    onOpenChange(next)
  }

  const onSubmit = async (values: FormValues) => {
    if (createNode.isPending) return
    try {
      const res = await createNode.mutateAsync({
        ...values,
        country_code: countryCode,
        ...quotaFormToPatch(quotaForm),
      })
      setCreated(res)
      toast.success(`节点「${res.node.name}」已创建`)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '创建节点失败')
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={handleClose}
      dirty={!created && (isDirty || extraDirty)}
      closeable={!createNode.isPending}
      wide
      title={created ? `节点「${created.node.name}」凭据已生成` : '新建节点'}
      footer={({ requestClose }) =>
        created ? (
          <Button variant="default" onClick={() => handleClose(false)}>
            完成，关闭
          </Button>
        ) : (
          <>
            <Button variant="outline" onClick={requestClose} disabled={createNode.isPending}>
              取消
            </Button>
            <Button variant="default" type="submit" form="create-node-form" disabled={createNode.isPending}>
              {createNode.isPending ? '创建中…' : '创建并生成令牌'}
            </Button>
          </>
        )
      }
    >
      {created ? (
        <TokenReveal
          token={created.token}
          installCommand={created.install_command}
          installCommandInsecure={created.install_command_insecure}
          uninstallCommand={created.uninstall_command}
          masterUrlConfigured={created.master_url_configured}
          nodeOnline={created.node.online}
        />
      ) : (
        <form id="create-node-form" onSubmit={handleSubmit(onSubmit)} className="flex flex-col gap-3.5">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="node-name">节点名称</Label>
            <Input id="node-name" placeholder="例如：东京-1" {...register('name')} />
            {errors.name && <p className="text-[12px] text-destructive">{errors.name.message}</p>}
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="node-address">节点地址（可选，域名或 IP）</Label>
            <Input
              id="node-address"
              className="tabular-mono"
              placeholder="留空则由 Agent 上报公网 IP 后自动填入"
              autoComplete="off"
              data-1p-ignore
              data-lpignore="true"
              spellCheck={false}
              {...register('address')}
            />
            {errors.address && <p className="text-[12px] text-destructive">{errors.address.message}</p>}
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="node-region">所在地区</Label>
            <NodeRegionSelect
              id="node-region"
              value={countryCode}
              onChange={setCountryCode}
            />
            <p className="m-0 text-[11.5px] text-muted-foreground">
              用于节点国旗展示及入站自动名称；默认按节点公网 IP 归属地自动识别。
            </p>
          </div>
          <NodeQuotaFields value={quotaForm} onChange={setQuotaForm} />
        </form>
      )}
    </Dialog>
  )
}
