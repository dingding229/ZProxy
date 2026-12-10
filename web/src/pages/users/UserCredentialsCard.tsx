import { useState } from 'react'
import { Check, Copy, Eye, EyeOff, KeyRound } from 'lucide-react'
import type { UserDetail } from '@/api/types'
import { useCopyFeedback } from '@/lib/clipboard'
import { maskSecret } from '@/lib/format'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'

function CredentialField({ label, value }: { label: string; value: string }) {
  const [shown, setShown] = useState(false)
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
  return (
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
        <CredentialField
          label="Socks5 凭据 (user:pass)"
          value={`${user.socks_user}:${user.socks_pass}`}
        />
        <CredentialField label="Snell PSK" value={user.snell_psk} />
        <CredentialField label="ShadowTLS v3 密码" value={user.shadowtls_pass} />
      </CardContent>
    </Card>
  )
}
