import { useState } from 'react'
import { Check, Copy, Eye, EyeOff, KeyRound, Pencil } from 'lucide-react'
import type { UserDetail } from '@/api/types'
import { useCopyFeedback } from '@/lib/clipboard'
import { maskSecret } from '@/lib/format'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { EditSocksCredsDialog } from '@/components/users/EditSocksCredsDialog'

function CredentialField({
  label,
  value,
  defaultVisible = false,
}: {
  label: string
  value: string
  defaultVisible?: boolean
}) {
  const [shown, setShown] = useState(defaultVisible)
  const { copied, copy } = useCopyFeedback(1800)

  return (
    <div className="flex min-h-[54px] items-center justify-between gap-3 rounded-[6px] border border-border bg-muted px-3 py-2">
      <div className="min-w-0 flex-1">
        <div className="text-[11px] leading-4 text-muted-foreground">{label}</div>
        <div
          className="tabular-mono mt-0.5 truncate text-[12px] leading-5 text-foreground"
          title={shown ? value : '点击右侧按钮查看全文'}
        >
          {shown ? value : maskSecret(value)}
        </div>
      </div>
      <div className="flex shrink-0 items-center gap-1">
        {!defaultVisible && (
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            className="size-7"
            onClick={() => setShown((v) => !v)}
            aria-label={shown ? `隐藏${label}` : `显示${label}`}
            title={shown ? '隐藏' : '显示'}
          >
            {shown ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
          </Button>
        )}
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          className="size-7"
          onClick={() => void copy(value, label)}
          aria-label={`复制${label}`}
          title="复制"
        >
          {copied ? (
            <Check className="size-3.5 text-success" />
          ) : (
            <Copy className="size-3.5" />
          )}
        </Button>
      </div>
    </div>
  )
}

export function UserCredentialsCard({
  user,
  onRequestReset,
}: {
  user: UserDetail
  onRequestReset: () => void
}) {
  const [editSocksOpen, setEditSocksOpen] = useState(false)

  return (
    <>
      <Card>
        <CardHeader>
          <div>
            <CardTitle>各协议凭据</CardTitle>
            <CardDescription>默认保留首尾 4 位方便核对，点击展开全文或直接复制</CardDescription>
          </div>
          <Button variant="destructive-outline" size="xs" onClick={onRequestReset}>
            <KeyRound />
            重置凭据
          </Button>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-2 md:grid-cols-2">
          <CredentialField label="VLESS UUID" value={user.uuid} />
          <CredentialField label="SS2022 用户密钥" value={user.ss_key} />
          <CredentialField label="AnyTLS 密码" value={user.anytls_pass} />
          <CredentialField label="Snell PSK" value={user.snell_psk} />
          <CredentialField label="ShadowTLS v3 密码" value={user.shadowtls_pass} />

          <div className="flex flex-col gap-2 rounded-[6px] border border-border bg-muted/40 p-2.5 md:col-span-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[12px] font-medium text-foreground">Socks5 账号</div>
                <div className="text-[11px] text-muted-foreground">
                  作用于该用户的所有 Socks5 入站
                </div>
              </div>
              <Button
                type="button"
                variant="outline"
                size="xs"
                data-testid="edit-socks-creds-btn"
                onClick={() => setEditSocksOpen(true)}
              >
                <Pencil className="size-3" />
                修改
              </Button>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <CredentialField label="Socks5 用户名" value={user.socks_user} defaultVisible />
              <CredentialField label="Socks5 密码" value={user.socks_pass} />
            </div>
          </div>
        </CardContent>
      </Card>

      <EditSocksCredsDialog
        open={editSocksOpen}
        onOpenChange={setEditSocksOpen}
        target={{
          userId: user.id,
          userName: user.name,
          socksUser: user.socks_user,
          socksPass: user.socks_pass,
        }}
      />
    </>
  )
}
