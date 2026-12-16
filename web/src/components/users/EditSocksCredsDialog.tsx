import { useEffect, useState, type FormEvent } from 'react'
import { Eye, EyeOff, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import { useUpdateUserSocksCredentials } from '@/api/users'
import { Dialog } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  generateRandomSocksPassword,
  generateRandomSocksUsername,
  validateSocksPasswordClient,
  validateSocksUsernameClient,
} from '@/lib/socksCreds'

export interface EditSocksCredsTarget {
  userId: number
  userName: string
  socksUser: string
  socksPass: string
}

export function EditSocksCredsDialog({
  open,
  onOpenChange,
  target,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  target: EditSocksCredsTarget | null
}) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [showPass, setShowPass] = useState(false)
  const [usernameErr, setUsernameErr] = useState('')
  const [passwordErr, setPasswordErr] = useState('')
  const [formErr, setFormErr] = useState('')

  const updateMut = useUpdateUserSocksCredentials(target?.userId ?? 0)

  useEffect(() => {
    if (!open || !target) return
    setUsername(target.socksUser)
    setPassword(target.socksPass)
    setShowPass(false)
    setUsernameErr('')
    setPasswordErr('')
    setFormErr('')
  }, [open, target])

  const dirty =
    target !== null && (username !== target.socksUser || password !== target.socksPass)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!target) return
    setUsernameErr('')
    setPasswordErr('')
    setFormErr('')

    const uErr = validateSocksUsernameClient(username)
    if (uErr) {
      setUsernameErr(uErr)
      return
    }
    const pErr = validateSocksPasswordClient(password, username)
    if (pErr) {
      setPasswordErr(pErr)
      return
    }

    if (username === target.socksUser && password === target.socksPass) {
      toast.info('Socks5 账号未发生变化')
      onOpenChange(false)
      return
    }

    const payload: { username?: string; password?: string } = {}
    if (username !== target.socksUser) payload.username = username
    if (password !== target.socksPass) payload.password = password

    try {
      await updateMut.mutateAsync(payload)
      toast.success('Socks5 账号已更新并下发到相关服务器')
      onOpenChange(false)
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 409 || err.code === 'socks_user_conflict') {
          setUsernameErr(err.message || 'Socks5 用户名已被其他用户使用')
          return
        }
        if (err.status === 400) {
          if (err.message.includes('用户名')) {
            setUsernameErr(err.message)
          } else if (err.message.includes('密码')) {
            setPasswordErr(err.message)
          } else {
            setFormErr(err.message)
          }
          return
        }
      }
      setFormErr(err instanceof Error ? err.message : '更新 Socks5 账号失败')
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={dirty}
      closeable={!updateMut.isPending}
      title={target ? `修改 Socks5 账号 · ${target.userName}` : '修改 Socks5 账号'}
      description="自定义该用户的 Socks5 用户名与密码。"
      footer={({ requestClose }) => (
        <>
          <Button type="button" variant="outline" onClick={requestClose} disabled={updateMut.isPending}>
            取消
          </Button>
          <Button
            type="submit"
            form="edit-socks-creds-form"
            variant="default"
            disabled={updateMut.isPending}
          >
            {updateMut.isPending ? '保存中…' : '保存并下发'}
          </Button>
        </>
      )}
    >
      <form
        id="edit-socks-creds-form"
        onSubmit={(e) => void handleSubmit(e)}
        className="flex flex-col gap-3.5"
      >
        <div className="rounded-[6px] border border-border bg-muted/60 px-3 py-2 text-[12px] leading-5 text-muted-foreground">
          作用于该用户的所有 Socks5 入站，保存后旧账号立即失效，客户端需要更新订阅。
        </div>

        {formErr && (
          <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
            {formErr}
          </div>
        )}

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="socks-cred-username">Socks5 用户名</Label>
          <div className="flex items-center gap-1.5">
            <Input
              id="socks-cred-username"
              className="tabular-mono min-w-0 flex-1"
              value={username}
              maxLength={64}
              autoComplete="off"
              onChange={(e) => {
                setUsername(e.target.value)
                setUsernameErr('')
              }}
              placeholder="1–64 位字母、数字或 . _ @ -"
            />
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="shrink-0"
              onClick={() => {
                setUsername(generateRandomSocksUsername())
                setUsernameErr('')
              }}
            >
              <RefreshCw className="size-3.5" />
              随机
            </Button>
          </div>
          {usernameErr ? (
            <p className="text-[12px] text-destructive">{usernameErr}</p>
          ) : (
            <p className="text-[11px] text-muted-foreground">
              全局唯一（不区分大小写），支持 1–64 位字母、数字及 . _ @ -
            </p>
          )}
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="socks-cred-password">Socks5 密码</Label>
          <div className="flex items-center gap-1.5">
            <div className="relative min-w-0 flex-1">
              <Input
                id="socks-cred-password"
                type={showPass ? 'text' : 'password'}
                className="tabular-mono w-full pr-9"
                value={password}
                maxLength={128}
                autoComplete="new-password"
                onChange={(e) => {
                  setPassword(e.target.value)
                  setPasswordErr('')
                }}
                placeholder="8–128 位可见 ASCII 字符"
              />
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                className="absolute right-1 top-1/2 size-7 -translate-y-1/2"
                onClick={() => setShowPass((v) => !v)}
                aria-label={showPass ? '隐藏密码' : '显示密码'}
                title={showPass ? '隐藏' : '显示'}
              >
                {showPass ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
              </Button>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="shrink-0"
              onClick={() => {
                setPassword(generateRandomSocksPassword())
                setShowPass(true)
                setPasswordErr('')
              }}
            >
              <RefreshCw className="size-3.5" />
              随机
            </Button>
          </div>
          {passwordErr ? (
            <p className="text-[12px] text-destructive">{passwordErr}</p>
          ) : (
            <p className="text-[11px] text-muted-foreground">
              8–128 位可见 ASCII，不含空白、逗号、引号和反斜杠，不可使用弱口令
            </p>
          )}
        </div>
      </form>
    </Dialog>
  )
}
