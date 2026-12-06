import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { useQueryClient } from '@tanstack/react-query'
import { z } from 'zod'
import { toast } from 'sonner'
import { ApiError, api, type CreateNodeResponse } from '@/lib/api'
import { zodResolver } from '@/lib/form'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { TokenReveal } from '@/components/TokenReveal'

const schema = z.object({
  name: z.string().trim().min(1, '请输入节点名称'),
  address: z.string().trim().min(1, '请输入节点地址（域名或 IP）'),
})

type FormValues = z.infer<typeof schema>

interface CreateNodeDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

export function CreateNodeDialog({ open, onOpenChange }: CreateNodeDialogProps) {
  const qc = useQueryClient()
  const [created, setCreated] = useState<CreateNodeResponse | null>(null)

  const {
    register,
    handleSubmit,
    reset,
    setError,
    formState: { errors, isSubmitting },
  } = useForm<FormValues>({
    resolver: zodResolver(schema),
    defaultValues: { name: '', address: '' },
  })

  const close = (next: boolean) => {
    if (!next) {
      reset()
      setCreated(null)
    }
    onOpenChange(next)
  }

  const onSubmit = async (values: FormValues) => {
    try {
      const res = await api.createNode(values.name, values.address)
      setCreated(res)
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      toast.success(`节点 ${res.node.name} 已创建`)
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setError('name', { message: '节点名称已存在' })
        return
      }
      toast.error(err instanceof Error ? err.message : '创建节点失败')
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={close}
      title={created ? `节点「${created.node.name}」已创建` : '新建节点'}
      description={created ? undefined : '创建后将生成一次性节点令牌与 Agent 安装命令。'}
    >
      {created ? (
        <TokenReveal
          token={created.token}
          installCommand={created.install_command}
          onDone={() => close(false)}
        />
      ) : (
        <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="cn-name">节点名称</Label>
            <Input id="cn-name" placeholder="例如：tokyo-1" {...register('name')} />
            {errors.name && <p className="text-xs text-destructive">{errors.name.message}</p>}
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="cn-addr">节点地址</Label>
            <Input id="cn-addr" placeholder="客户端连接用的域名或 IP" {...register('address')} />
            {errors.address && <p className="text-xs text-destructive">{errors.address.message}</p>}
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="outline" onClick={() => close(false)}>
              取消
            </Button>
            <Button type="submit" disabled={isSubmitting}>
              {isSubmitting ? '创建中...' : '创建节点'}
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  )
}
