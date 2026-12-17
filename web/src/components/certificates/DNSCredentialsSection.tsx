import { useEffect, useRef, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  Globe,
  KeyRound,
  Loader2,
  Pencil,
  Plus,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  useCreateDNSCredential,
  useDeleteDNSCredential,
  useDNSCredentials,
  useUpdateDNSCredential,
  useVerifyDNSCredential,
} from '@/api/certificates'
import { ApiError } from '@/api/http'
import type { DNSCredential, VerifyDNSCredentialResponse } from '@/api/types'
import { isValidDisplayName } from '@/lib/displayName'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { FieldError, FieldHint } from './CertShared'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

export function DNSCredentialsSection() {
  const credsQ = useDNSCredentials()
  const createMut = useCreateDNSCredential()
  const updateMut = useUpdateDNSCredential()
  const deleteMut = useDeleteDNSCredential()
  const verifyMut = useVerifyDNSCredential()

  const [formOpen, setFormOpen] = useState(false)
  const [editing, setEditing] = useState<DNSCredential | null>(null)
  const [name, setName] = useState('')
  const [provider, setProvider] = useState('cloudflare')
  const [token, setToken] = useState('')
  const [zoneHint, setZoneHint] = useState('')
  const [formErr, setFormErr] = useState('')

  const [deleting, setDeleting] = useState<DNSCredential | null>(null)
  const [verifyingId, setVerifyingId] = useState<number | null>(null)
  const [verifyTarget, setVerifyTarget] = useState<DNSCredential | null>(null)
  const [verifyResult, setVerifyResult] = useState<VerifyDNSCredentialResponse | null>(null)

  const creds = credsQ.data ?? []

  useEffect(() => {
    if (!formOpen) {
      setFormErr('')
      setToken('')
    }
  }, [formOpen])

  const openCreate = () => {
    setEditing(null)
    setName('')
    setProvider('cloudflare')
    setToken('')
    setZoneHint('')
    setFormErr('')
    setFormOpen(true)
  }

  const openEdit = (c: DNSCredential) => {
    setEditing(c)
    setName(c.name)
    setProvider(c.provider)
    setToken('') // Token 永不回显
    setZoneHint(c.zone_hint)
    setFormErr('')
    setFormOpen(true)
  }

  const handleSave = async () => {
    setFormErr('')
    const trimmedName = name.trim()
    if (!isValidDisplayName(trimmedName)) {
      setFormErr('凭据名称需为 1–64 个字符')
      return
    }
    if (!editing && !token.trim()) {
      setFormErr('请输入 DNS API Token')
      return
    }
    try {
      if (editing) {
        await updateMut.mutateAsync({
          id: editing.id,
          name: trimmedName,
          zone_hint: zoneHint.trim(),
          ...(token.trim() ? { token: token.trim() } : {}),
        })
        toast.success(`已更新 DNS 凭据「${trimmedName}」`)
      } else {
        await createMut.mutateAsync({
          name: trimmedName,
          provider,
          token: token.trim(),
          zone_hint: zoneHint.trim(),
        })
        toast.success(`已添加 DNS 凭据「${trimmedName}」`)
      }
      setFormOpen(false)
    } catch (err) {
      setFormErr(err instanceof ApiError ? err.message : '保存 DNS 凭据失败')
    }
  }

  const handleConfirmDelete = async () => {
    if (!deleting) return
    try {
      await deleteMut.mutateAsync(deleting.id)
      toast.success(`已删除 DNS 凭据「${deleting.name}」`)
      setDeleting(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '删除 DNS 凭据失败')
    }
  }

  const verifySeqRef = useRef(0)

  const handleVerify = async (c: DNSCredential) => {
    const seq = ++verifySeqRef.current
    setVerifyingId(c.id)
    setVerifyTarget(c)
    setVerifyResult(null)
    try {
      const res = await verifyMut.mutateAsync(c.id)
      if (verifySeqRef.current !== seq) return
      setVerifyResult(res)
    } catch (err) {
      if (verifySeqRef.current !== seq) return
      setVerifyResult({
        ok: false,
        zones: [],
        error: err instanceof ApiError ? err.message : '验证请求失败',
      })
    } finally {
      if (verifySeqRef.current === seq) {
        setVerifyingId(null)
      }
    }
  }

  if (credsQ.isLoading && creds.length === 0) {
    return (
      <Card>
        <CardContent className="flex flex-col gap-3">
          <Skeleton className="h-8 w-52" />
          <Skeleton className="h-12 w-full" />
          <Skeleton className="h-12 w-full" />
        </CardContent>
      </Card>
    )
  }

  if (credsQ.isError) {
    return (
      <ErrorState
        title="加载 DNS 凭据失败"
        message={credsQ.error instanceof Error ? credsQ.error.message : '请稍后重试'}
        onRetry={() => void credsQ.refetch()}
      />
    )
  }

  return (
    <>
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3">
          <div>
            <CardTitle>DNS 凭据</CardTitle>
            <CardDescription>
              用于 ACME DNS-01 自动质询（支持泛域名证书）；API Token 经主控密钥加密存储，录入后永不回显。
            </CardDescription>
          </div>
          <Button variant="default" size="sm" onClick={openCreate}>
            <Plus />
            添加凭据
          </Button>
        </CardHeader>

        {creds.length === 0 ? (
          <CardContent className="p-0">
            <EmptyState
              icon={<Globe />}
              title="还没有 DNS 凭据"
              description="添加 Cloudflare API Token（需要 Zone:DNS:Edit 权限）后即可自动申请与续期泛域名证书。"
              action={
                <Button variant="default" onClick={openCreate}>
                  <Plus />
                  添加第一个 DNS 凭据
                </Button>
              }
            />
          </CardContent>
        ) : (
          <>
            {/* Desktop Table */}
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>名称</TableHead>
                    <TableHead>服务商</TableHead>
                    <TableHead>Zone 提示</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead>创建时间</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {creds.map((c) => (
                    <TableRow key={c.id}>
                      <TableCell className="font-semibold text-foreground">{c.name}</TableCell>
                      <TableCell>
                        <Badge variant="info" className="uppercase">
                          {c.provider}
                        </Badge>
                      </TableCell>
                      <TableCell className="tabular-mono text-[12.5px] text-muted-foreground">
                        {c.zone_hint || '—'}
                      </TableCell>
                      <TableCell>
                        {c.needs_reentry ? (
                          <Badge variant="destructive">
                            <KeyRound className="size-3" />
                            需重录 Token
                          </Badge>
                        ) : (
                          <Badge variant="success">
                            <ShieldCheck className="size-3" />
                            可用
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="tabular-mono text-[12px] text-muted-foreground">
                        {fmtTime(c.created_at)}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          <Button
                            size="xs"
                            variant="outline"
                            disabled={c.needs_reentry || verifyingId === c.id}
                            onClick={() => void handleVerify(c)}
                          >
                            {verifyingId === c.id ? (
                              <Loader2 className="animate-spin" />
                            ) : (
                              <ShieldCheck />
                            )}
                            验证
                          </Button>
                          <Button size="xs" variant="ghost" onClick={() => openEdit(c)} title="编辑">
                            <Pencil />
                            编辑
                          </Button>
                          <Button
                            size="xs"
                            variant="ghost"
                            className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                            onClick={() => setDeleting(c)}
                            title="删除"
                          >
                            <Trash2 />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>

            {/* Mobile Cards */}
            <div className="flex flex-col divide-y divide-border md:hidden">
              {creds.map((c) => (
                <div key={c.id} className="flex flex-col gap-2.5 p-4">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="truncate text-[14px] font-semibold text-foreground">{c.name}</div>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5">
                        <Badge variant="info" className="uppercase">
                          {c.provider}
                        </Badge>
                        {c.needs_reentry ? (
                          <Badge variant="destructive">
                            <KeyRound className="size-3" />
                            需重录 Token
                          </Badge>
                        ) : (
                          <Badge variant="success">可用</Badge>
                        )}
                      </div>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-muted-foreground">
                    <span className="tabular-mono">Zone 提示：{c.zone_hint || '—'}</span>
                    <span className="tabular-mono">{fmtTime(c.created_at)}</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <Button
                      size="xs"
                      variant="outline"
                      disabled={c.needs_reentry || verifyingId === c.id}
                      onClick={() => void handleVerify(c)}
                    >
                      {verifyingId === c.id ? <Loader2 className="animate-spin" /> : <ShieldCheck />}
                      验证
                    </Button>
                    <Button size="xs" variant="outline" onClick={() => openEdit(c)}>
                      <Pencil />
                      编辑
                    </Button>
                    <Button size="xs" variant="destructive-outline" onClick={() => setDeleting(c)}>
                      <Trash2 />
                      删除
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </>
        )}
      </Card>

      {/* Create / Edit Dialog */}
      <Dialog
        open={formOpen}
        onOpenChange={setFormOpen}
        dirty={
          editing
            ? name !== editing.name || zoneHint !== (editing.zone_hint ?? '') || Boolean(token.trim())
            : Boolean(name.trim() || zoneHint.trim() || token.trim())
        }
        closeable={!createMut.isPending && !updateMut.isPending}
        title={editing ? `编辑 DNS 凭据：${editing.name}` : '添加 DNS 凭据'}
        description={
          editing
            ? '出于安全考虑，现有 Token 不会回显；如需更换请填写新 Token，留空则保持不变。'
            : '推荐使用仅具备目标域名 Zone:DNS:Edit 权限的 Cloudflare Scoped API Token。'
        }
        footer={({ requestClose }) => (
          <>
            <Button
              variant="outline"
              onClick={requestClose}
              disabled={createMut.isPending || updateMut.isPending}
            >
              取消
            </Button>
            <Button
              variant="default"
              onClick={() => void handleSave()}
              disabled={createMut.isPending || updateMut.isPending}
            >
              {createMut.isPending || updateMut.isPending ? '保存中…' : '保存'}
            </Button>
          </>
        )}
      >
        <div className="flex flex-col gap-3.5">
          <div>
            <Label htmlFor="dns-name">凭据名称</Label>
            <Input
              id="dns-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="例如：cf-prod-dns"
            />
          </div>

          {!editing && (
            <div>
              <Label>DNS 服务商</Label>
              <Select
                value={provider}
                onChange={setProvider}
                className="w-full"
                options={[{ value: 'cloudflare', label: 'Cloudflare (API Token)' }]}
              />
            </div>
          )}

          <div>
            <Label htmlFor="dns-token">
              API Token{editing ? '（留空保持不变）' : ''}
            </Label>
            <Input
              id="dns-token"
              type="password"
              autoComplete="new-password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder={editing ? '输入新 Token 以覆盖（留空则不修改）' : '粘贴 Cloudflare API Token'}
            />
            {editing?.needs_reentry && (
              <div className="mt-1.5 flex items-center gap-1.5 text-[12px] text-destructive">
                <AlertTriangle className="size-3.5 shrink-0" />
                该凭据因主控密钥变更而失效，请重新输入 API Token。
              </div>
            )}
          </div>

          <div>
            <Label htmlFor="dns-zone-hint">Zone 提示（可选）</Label>
            <Input
              id="dns-zone-hint"
              value={zoneHint}
              onChange={(e) => setZoneHint(e.target.value)}
              placeholder="例如：example.com"
            />
            <FieldHint>仅作为备注或主域提示，便于多凭据场景快速识别。</FieldHint>
          </div>

          {formErr && <FieldError>{formErr}</FieldError>}
        </div>
      </Dialog>

      {/* Verify Result Dialog */}
      <Dialog
        open={Boolean(verifyTarget)}
        onOpenChange={(o) => {
          if (!o) {
            setVerifyTarget(null)
            setVerifyResult(null)
          }
        }}
        title={`验证 DNS 凭据${verifyTarget ? `：${verifyTarget.name}` : ''}`}
        footer={
          <Button
            variant="default"
            onClick={() => {
              setVerifyTarget(null)
              setVerifyResult(null)
            }}
          >
            关闭
          </Button>
        }
      >
        {verifyingId !== null || !verifyResult ? (
          <div className="flex items-center gap-2.5 py-6 text-[13px] text-muted-foreground">
            <Loader2 className="size-4 animate-spin text-primary-ink" />
            正在向服务商 API 验证凭据并拉取可访问的 Zone 列表…
          </div>
        ) : verifyResult.ok ? (
          <div className="flex flex-col gap-3">
            <div className="flex items-center gap-2 rounded-[8px] border border-success-border bg-success-soft px-3.5 py-2.5 text-[13px] font-medium text-success">
              <CheckCircle2 className="size-4 shrink-0" />
              凭据有效，共检测到 {verifyResult.zones.length} 个可访问的 Zone
            </div>
            {verifyResult.zones.length > 0 ? (
              <div className="max-h-[260px] divide-y divide-border overflow-y-auto rounded-[8px] border border-border">
                {verifyResult.zones.map((z) => (
                  <div key={z.id} className="flex items-center justify-between gap-2 px-3 py-2 text-[13px]">
                    <span className="tabular-mono font-medium text-foreground">{z.name}</span>
                    <Badge variant={z.status === 'active' ? 'success' : 'default'}>{z.status}</Badge>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-[12.5px] text-muted-foreground">
                未返回任何 Zone，请确认 API Token 已授予目标域名的 Zone:Read 与 Zone:DNS:Edit 权限。
              </p>
            )}
          </div>
        ) : (
          <div className="flex items-start gap-2.5 rounded-[8px] border border-destructive-border bg-destructive-soft px-3.5 py-3 text-[13px] text-destructive">
            <XCircle className="mt-0.5 size-4 shrink-0" />
            <div className="min-w-0">
              <div className="font-semibold">凭据验证失败</div>
              <div className="mt-0.5 break-all text-[12.5px]">
                {verifyResult.error || '无法连接服务商 API 或 Token 无效'}
              </div>
            </div>
          </div>
        )}
      </Dialog>

      {/* Delete Confirm */}
      <ConfirmDialog
        open={Boolean(deleting)}
        onOpenChange={(o) => {
          if (!o) setDeleting(null)
        }}
        title="删除 DNS 凭据"
        description={
          deleting
            ? `确定要删除 DNS 凭据「${deleting.name}」吗？若仍有 ACME 证书依赖该凭据，后续自动续期将失败。`
            : ''
        }
        confirmLabel="确认删除"
        destructive
        loading={deleteMut.isPending}
        onConfirm={handleConfirmDelete}
      />
    </>
  )
}
