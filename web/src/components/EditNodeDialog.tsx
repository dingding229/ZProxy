import { useEffect, useState } from 'react'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { toast } from 'sonner'
import { useUpdateNode, type NodeItem } from '@/api/nodes'
import { ApiError } from '@/api/http'
import { zodResolver } from '@/lib/form'
import { isValidNodeAddress, NODE_ADDRESS_ERROR } from '@/lib/nodeAddress'
import { Dialog } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { NodeQuotaFields } from './nodes/NodeQuotaFields'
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
    .min(1, '请输入公网地址（域名或 IP）')
    .max(255, '地址过长')
    .refine(isValidNodeAddress, NODE_ADDRESS_ERROR),
  relay_address: z
    .string()
    .trim()
    .max(255, '中转专用地址过长')
    .refine((v) => !v || isValidNodeAddress(v), '中转专用地址必须是合法的域名、IPv4 或 IPv6 地址'),
})

type FormValues = z.infer<typeof schema>

export function EditNodeDialog({
  open,
  onOpenChange,
  node,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  node: NodeItem
}) {
  const updateNode = useUpdateNode(node.id)
  const [quotaForm, setQuotaForm] = useState<NodeQuotaFormState>(() => defaultQuotaFormState(node))
  const {
    register,
    handleSubmit,
    reset,
    formState: { errors },
  } = useForm<FormValues>({
    resolver: zodResolver(schema),
    defaultValues: {
      name: node.name,
      address: node.address,
      relay_address: node.relay_address ?? '',
    },
  })

  useEffect(() => {
    if (!open) return
    reset({
      name: node.name,
      address: node.address,
      relay_address: node.relay_address ?? '',
    })
    setQuotaForm(defaultQuotaFormState(node))
  }, [open, node, reset])

  const onSubmit = async (values: FormValues) => {
    try {
      await updateNode.mutateAsync({
        name: values.name,
        address: values.address,
        relay_address: values.relay_address,
        ...quotaFormToPatch(quotaForm),
      })
      toast.success(`节点「${values.name}」已更新`)
      onOpenChange(false)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '更新节点失败')
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      wide
      title={`编辑节点 · ${node.name}`}
      footer={
        <>
          <Button
            type="button"
            variant="outline"
            onClick={() => onOpenChange(false)}
            disabled={updateNode.isPending}
          >
            取消
          </Button>
          <Button
            type="submit"
            form="edit-node-form"
            disabled={updateNode.isPending}
          >
            {updateNode.isPending ? '保存中...' : '保存修改'}
          </Button>
        </>
      }
    >
      <form id="edit-node-form" onSubmit={handleSubmit(onSubmit)} className="flex flex-col gap-3.5">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="edit-node-name">节点名称</Label>
          <Input id="edit-node-name" {...register('name')} />
          {errors.name && <p className="text-[12px] text-destructive">{errors.name.message}</p>}
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="edit-node-address">公网地址（域名或 IP）</Label>
          <Input
            id="edit-node-address"
            className="tabular-mono"
            autoComplete="off"
            data-1p-ignore
            data-lpignore="true"
            spellCheck={false}
            {...register('address')}
          />
          {errors.address && (
            <p className="text-[12px] text-destructive">{errors.address.message}</p>
          )}
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="edit-node-relay-addr">中转专用地址（可选）</Label>
          <Input
            id="edit-node-relay-addr"
            className="tabular-mono"
            placeholder="例如：10.10.0.1 或专线域名（留空则使用公网地址）"
            autoComplete="off"
            data-1p-ignore
            data-lpignore="true"
            spellCheck={false}
            {...register('relay_address')}
          />
          <p className="m-0 text-[11px] text-muted-foreground">
            留空时中转入口自动使用公网地址；变更后指向本节点的中转入口目标会自动同步。
          </p>
          {errors.relay_address && (
            <p className="text-[12px] text-destructive">{errors.relay_address.message}</p>
          )}
        </div>

        <NodeQuotaFields value={quotaForm} onChange={setQuotaForm} />
      </form>
    </Dialog>
  )
}
