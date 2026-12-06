import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { toast } from 'sonner'
import { useChangePassword } from '@/api/auth'
import { ApiError } from '@/api/http'
import { zodResolver } from '@/lib/form'
import { Dialog } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

const schema = z
  .object({
    old_password: z.string().min(1, '请输入当前密码'),
    new_password: z.string().min(8, '新密码至少 8 位'),
    confirm_password: z.string().min(1, '请确认新密码'),
  })
  .refine((v) => v.new_password === v.confirm_password, {
    path: ['confirm_password'],
    message: '两次输入的新密码不一致',
  })

type FormValues = z.infer<typeof schema>

export function ChangePasswordDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const changePwd = useChangePassword()
  const {
    register,
    handleSubmit,
    reset,
    formState: { errors },
  } = useForm<FormValues>({ resolver: zodResolver(schema) })

  const onSubmit = async (values: FormValues) => {
    try {
      await changePwd.mutateAsync({
        oldPassword: values.old_password,
        newPassword: values.new_password,
      })
      toast.success('管理员密码已更新')
      reset()
      onOpenChange(false)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '修改密码失败')
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(v) => {
        if (!v) reset()
        onOpenChange(v)
      }}
      title="修改管理员密码"
      footer={
        <>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={changePwd.isPending}>
            取消
          </Button>
          <Button variant="default" type="submit" form="change-pwd-form" disabled={changePwd.isPending}>
            {changePwd.isPending ? '保存中...' : '更新密码'}
          </Button>
        </>
      }
    >
      <form id="change-pwd-form" onSubmit={handleSubmit(onSubmit)} className="flex flex-col gap-3.5">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="old_password">当前密码</Label>
          <Input id="old_password" type="password" autoComplete="current-password" {...register('old_password')} />
          {errors.old_password && <p className="text-[12px] text-destructive">{errors.old_password.message}</p>}
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="new_password">新密码（至少 8 位）</Label>
          <Input id="new_password" type="password" autoComplete="new-password" {...register('new_password')} />
          {errors.new_password && <p className="text-[12px] text-destructive">{errors.new_password.message}</p>}
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="confirm_password">确认新密码</Label>
          <Input id="confirm_password" type="password" autoComplete="new-password" {...register('confirm_password')} />
          {errors.confirm_password && <p className="text-[12px] text-destructive">{errors.confirm_password.message}</p>}
        </div>
      </form>
    </Dialog>
  )
}
