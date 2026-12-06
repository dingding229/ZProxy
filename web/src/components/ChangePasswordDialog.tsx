import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { toast } from 'sonner'
import { ApiError, api } from '@/lib/api'
import { zodResolver } from '@/lib/form'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

const schema = z
  .object({
    old_password: z.string().min(1, '请输入当前密码'),
    new_password: z.string().min(8, '新密码至少 8 位'),
    confirm_password: z.string().min(1, '请再次输入新密码'),
  })
  .refine((v) => v.new_password === v.confirm_password, {
    path: ['confirm_password'],
    message: '两次输入的新密码不一致',
  })

type FormValues = z.infer<typeof schema>

interface ChangePasswordDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

export function ChangePasswordDialog({ open, onOpenChange }: ChangePasswordDialogProps) {
  const {
    register,
    handleSubmit,
    reset,
    setError,
    formState: { errors, isSubmitting },
  } = useForm<FormValues>({
    resolver: zodResolver(schema),
    defaultValues: { old_password: '', new_password: '', confirm_password: '' },
  })

  const close = (next: boolean) => {
    if (!next) reset()
    onOpenChange(next)
  }

  const onSubmit = async (values: FormValues) => {
    try {
      await api.changePassword(values.old_password, values.new_password)
      toast.success('密码修改成功，其他设备的会话已注销')
      close(false)
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'invalid_password') {
          setError('old_password', { message: '当前密码不正确' })
          return
        }
        if (err.code === 'weak_password') {
          setError('new_password', { message: '新密码至少 8 位' })
          return
        }
        toast.error(err.message)
      } else {
        toast.error('修改密码失败')
      }
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={close}
      title="修改密码"
      description="修改成功后，除当前浏览器外的其他登录会话将被自动注销。"
    >
      <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
        <div className="space-y-1.5">
          <Label htmlFor="cp-old">当前密码</Label>
          <Input id="cp-old" type="password" autoComplete="current-password" {...register('old_password')} />
          {errors.old_password && <p className="text-xs text-destructive">{errors.old_password.message}</p>}
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="cp-new">新密码（至少 8 位）</Label>
          <Input id="cp-new" type="password" autoComplete="new-password" {...register('new_password')} />
          {errors.new_password && <p className="text-xs text-destructive">{errors.new_password.message}</p>}
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="cp-confirm">确认新密码</Label>
          <Input id="cp-confirm" type="password" autoComplete="new-password" {...register('confirm_password')} />
          {errors.confirm_password && <p className="text-xs text-destructive">{errors.confirm_password.message}</p>}
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <Button variant="outline" onClick={() => close(false)}>
            取消
          </Button>
          <Button type="submit" disabled={isSubmitting}>
            {isSubmitting ? '提交中...' : '确认修改'}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}
