import { useEffect, useRef } from 'react'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import { useCreateUser, useUpdateUser } from '@/api/users'
import { zodResolver } from '@/lib/form'
import { Dialog } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { SegmentedControl } from '@/components/ui/tabs'
import {
  validateSocksPasswordClient,
  validateSocksUsernameClient,
} from '@/lib/socksCreds'

const formSchema = z.object({
  name: z.string().trim().min(1, '请输入用户名称'),
  note: z.string().trim(),
  enabled: z.boolean(),
  socks_user: z.string(),
  socks_pass: z.string(),
})

type FormValues = z.infer<typeof formSchema>

export interface EditableUser {
  id: number
  name: string
  note: string
  enabled: boolean
}

export function UserFormDialog({
  open,
  onOpenChange,
  user,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  user: EditableUser | null
}) {
  const isEdit = user !== null
  const createMut = useCreateUser()
  const updateMut = useUpdateUser(user?.id ?? 0)
  const isPending = createMut.isPending || updateMut.isPending

  const {
    register,
    handleSubmit,
    reset,
    watch,
    setValue,
    setError,
    formState: { errors, isDirty },
  } = useForm<FormValues>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      name: user?.name ?? '',
      note: user?.note ?? '',
      enabled: user?.enabled ?? true,
      socks_user: '',
      socks_pass: '',
    },
  })

  const initKeyRef = useRef<string | null>(null)
  const userId = user?.id ?? null

  useEffect(() => {
    if (!open) {
      initKeyRef.current = null
      return
    }
    const key = userId === null ? 'new' : `edit:${userId}`
    if (initKeyRef.current === key) return
    initKeyRef.current = key
    reset({
      name: user?.name ?? '',
      note: user?.note ?? '',
      enabled: user?.enabled ?? true,
      socks_user: '',
      socks_pass: '',
    })
    // 仅在弹窗打开或切换编辑目标时初始化，避免父组件重渲染/后台刷新冲掉未保存输入
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, userId, reset])

  const enabledVal = watch('enabled')

  const onSubmit = async (values: FormValues) => {
    try {
      if (isEdit && user) {
        await updateMut.mutateAsync({
          name: values.name,
          note: values.note,
          enabled: values.enabled,
        })
        toast.success(`已更新用户「${values.name}」`)
      } else {
        const socksUser = values.socks_user.trim()
        const socksPass = values.socks_pass
        if (socksUser) {
          const uErr = validateSocksUsernameClient(socksUser)
          if (uErr) {
            setError('socks_user', { message: uErr })
            return
          }
        }
        if (socksPass) {
          const pErr = validateSocksPasswordClient(socksPass, socksUser)
          if (pErr) {
            setError('socks_pass', { message: pErr })
            return
          }
        }
        await createMut.mutateAsync({
          name: values.name,
          note: values.note || undefined,
          socks_user: socksUser || undefined,
          socks_pass: socksPass || undefined,
        })
        toast.success(`已创建用户「${values.name}」，多协议凭据已自动生成`)
      }
      onOpenChange(false)
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        if (err.code === 'socks_user_conflict') {
          setError('socks_user', { message: err.message || 'Socks5 用户名已被其他用户使用' })
        } else {
          setError('name', { message: '用户名称已存在' })
        }
        return
      }
      if (err instanceof ApiError && err.status === 400) {
        if (err.message.includes('Socks5 用户名')) {
          setError('socks_user', { message: err.message })
          return
        }
        if (err.message.includes('Socks5 密码')) {
          setError('socks_pass', { message: err.message })
          return
        }
      }
      toast.error(err instanceof Error ? err.message : isEdit ? '更新用户失败' : '创建用户失败')
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={isDirty}
      closeable={!isPending}
      title={isEdit ? `编辑用户 · ${user.name}` : '新建用户'}
      description={
        isEdit
          ? '修改用户名称、备注或启用状态；状态变更会自动下发到关联服务器。'
          : '创建后将自动生成 VLESS UUID、SS2022 密钥、AnyTLS 密码、Socks5 账密、Snell PSK 与订阅令牌。'
      }
      footer={({ requestClose }) => (
        <>
          <Button variant="outline" onClick={requestClose} disabled={isPending}>
            取消
          </Button>
          <Button variant="default" type="submit" form="user-form" disabled={isPending}>
            {isPending ? '保存中…' : isEdit ? '保存更改' : '创建用户'}
          </Button>
        </>
      )}
    >
      <form id="user-form" onSubmit={handleSubmit(onSubmit)} className="flex flex-col gap-3.5">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="uf-name">用户名称</Label>
          <Input id="uf-name" placeholder="例如：陈默 或 alice" autoFocus {...register('name')} />
          {errors.name && <p className="text-[12px] text-destructive">{errors.name.message}</p>}
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="uf-note">备注（可选）</Label>
          <Input id="uf-note" placeholder="设备说明或用途" {...register('note')} />
        </div>

        {!isEdit && (
          <details className="rounded-[8px] border border-border bg-muted/40 px-3 py-2">
            <summary className="cursor-pointer select-none text-[12.5px] font-medium text-foreground">
              高级选项（可选：自定义 Socks5 账号）
            </summary>
            <div className="mt-3 flex flex-col gap-3">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="uf-socks-user">Socks5 用户名（留空自动生成）</Label>
                <Input
                  id="uf-socks-user"
                  className="tabular-mono"
                  maxLength={64}
                  autoComplete="off"
                  placeholder="留空自动生成，1–64 位字母、数字或 . _ @ -"
                  {...register('socks_user')}
                />
                {errors.socks_user && (
                  <p className="text-[12px] text-destructive">{errors.socks_user.message}</p>
                )}
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="uf-socks-pass">Socks5 密码（留空自动生成）</Label>
                <Input
                  id="uf-socks-pass"
                  type="password"
                  className="tabular-mono"
                  maxLength={128}
                  autoComplete="new-password"
                  placeholder="留空自动生成，8–128 位可见 ASCII"
                  {...register('socks_pass')}
                />
                {errors.socks_pass && (
                  <p className="text-[12px] text-destructive">{errors.socks_pass.message}</p>
                )}
              </div>
            </div>
          </details>
        )}

        {isEdit && (
          <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted px-3 py-2.5">
            <div>
              <div className="text-[13px] font-medium text-foreground">账号状态</div>
              <div className="text-[12px] text-muted-foreground">暂停后将从所有关联服务器热移除该用户</div>
            </div>
            <SegmentedControl
              value={enabledVal ? 'enabled' : 'disabled'}
              onChange={(v) => setValue('enabled', v === 'enabled', { shouldDirty: true })}
              items={[
                { value: 'enabled', label: '启用' },
                { value: 'disabled', label: '已暂停' },
              ]}
            />
          </div>
        )}
      </form>
    </Dialog>
  )
}
