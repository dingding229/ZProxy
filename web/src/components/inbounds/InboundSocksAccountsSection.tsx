import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { Check, Copy, Eye, EyeOff, Pencil } from 'lucide-react'
import { useInboundSocksAccounts, type InboundSocksAccount } from '@/api/inbounds'
import { useCopyFeedback } from '@/lib/clipboard'
import { maskSecret } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import {
  EditSocksCredsDialog,
  type EditSocksCredsTarget,
} from '@/components/users/EditSocksCredsDialog'

function AccountRow({
  account,
  compact,
  onEdit,
}: {
  account: InboundSocksAccount
  compact?: boolean
  onEdit: (acc: InboundSocksAccount) => void
}) {
  const [showPass, setShowPass] = useState(false)
  const userCopy = useCopyFeedback(1800)
  const passCopy = useCopyFeedback(1800)

  return (
    <div className="flex flex-col gap-2 rounded-[6px] border border-border bg-muted/40 px-3 py-2.5 sm:flex-row sm:items-center sm:justify-between">
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-center gap-1.5">
          {compact ? (
            <span className="truncate text-[13px] font-medium text-foreground">
              {account.user_name}
            </span>
          ) : (
            <Link
              to="/users/$userId"
              params={{ userId: String(account.user_id) }}
              className="truncate text-[13px] font-medium text-primary-ink hover:underline"
            >
              {account.user_name}
            </Link>
          )}
          {!account.enabled && <Badge variant="default">已暂停</Badge>}
        </div>

        <div className="flex flex-col gap-1 text-[12px] sm:flex-row sm:flex-wrap sm:items-center sm:gap-x-4 sm:gap-y-1">
          <div className="flex min-w-0 items-center gap-1">
            <span className="shrink-0 text-muted-foreground">用户名:</span>
            <span className="tabular-mono truncate text-foreground" title={account.socks_user}>
              {account.socks_user}
            </span>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              className="size-6 shrink-0"
              onClick={() => void userCopy.copy(account.socks_user, 'Socks5 用户名')}
              aria-label={`复制 ${account.user_name} 的 Socks5 用户名`}
              title="复制用户名"
            >
              {userCopy.copied ? (
                <Check className="size-3 text-success" />
              ) : (
                <Copy className="size-3" />
              )}
            </Button>
          </div>

          <div className="flex min-w-0 items-center gap-1">
            <span className="shrink-0 text-muted-foreground">密码:</span>
            <span
              className="tabular-mono truncate text-foreground"
              title={showPass ? account.socks_pass : '点击右侧按钮查看全文'}
            >
              {showPass ? account.socks_pass : maskSecret(account.socks_pass)}
            </span>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              className="size-6 shrink-0"
              onClick={() => setShowPass((v) => !v)}
              aria-label={showPass ? '隐藏密码' : '显示密码'}
              title={showPass ? '隐藏' : '显示'}
            >
              {showPass ? <EyeOff className="size-3" /> : <Eye className="size-3" />}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              className="size-6 shrink-0"
              onClick={() => void passCopy.copy(account.socks_pass, 'Socks5 密码')}
              aria-label={`复制 ${account.user_name} 的 Socks5 密码`}
              title="复制密码"
            >
              {passCopy.copied ? (
                <Check className="size-3 text-success" />
              ) : (
                <Copy className="size-3" />
              )}
            </Button>
          </div>
        </div>
      </div>

      <div className="flex shrink-0 items-center justify-end">
        <Button
          type="button"
          variant="outline"
          size="xs"
          onClick={() => onEdit(account)}
        >
          <Pencil className="size-3" />
          修改
        </Button>
      </div>
    </div>
  )
}

export function InboundSocksAccountsSection({
  inboundId,
  compact = false,
}: {
  inboundId: number | null
  compact?: boolean
}) {
  const [editTarget, setEditTarget] = useState<EditSocksCredsTarget | null>(null)
  const accountsQ = useInboundSocksAccounts(inboundId ?? 0, {
    enabled: inboundId !== null && inboundId > 0,
  })

  if (inboundId === null) {
    return (
      <div className="rounded-[6px] border border-border bg-muted/50 px-3 py-2.5 text-[12px] leading-5 text-muted-foreground">
        Socks5 账号按用户管理，每位用户使用同一套用户名和密码访问其有权使用的所有 Socks5 入站。创建入站后，请先在套餐中将该入站分配给用户，即可在此查看或修改用户账号。
      </div>
    )
  }

  const accounts = accountsQ.data?.accounts ?? []

  return (
    <div className="flex flex-col gap-2.5">
      {accountsQ.isLoading ? (
        <div className="flex flex-col gap-2">
          <Skeleton className="h-14 w-full" />
          <Skeleton className="h-14 w-full" />
        </div>
      ) : accounts.length === 0 ? (
        <div className="rounded-[6px] border border-dashed border-border px-3 py-3 text-[12px] leading-5 text-muted-foreground">
          暂无授权用户。请先在
          {compact ? (
            '「套餐管理」'
          ) : (
            <Link to="/plans" className="mx-0.5 font-medium text-primary-ink hover:underline">
              套餐管理
            </Link>
          )}
          中将此入站分配给用户，之后即可在此查看和修改对应的 Socks5 账号。
        </div>
      ) : (
        <div className="flex flex-col gap-2">
          {accounts.map((acc) => (
            <AccountRow
              key={acc.user_id}
              account={acc}
              compact={compact}
              onEdit={(a) =>
                setEditTarget({
                  userId: a.user_id,
                  userName: a.user_name,
                  socksUser: a.socks_user,
                  socksPass: a.socks_pass,
                })
              }
            />
          ))}
        </div>
      )}

      <EditSocksCredsDialog
        open={editTarget !== null}
        onOpenChange={(v) => {
          if (!v) setEditTarget(null)
        }}
        target={editTarget}
      />
    </div>
  )
}
