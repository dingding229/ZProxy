import { useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import {
  AlertTriangle,
  ArrowLeft,
  ExternalLink,
  Inbox,
  KeyRound,
  Pencil,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import { useCertificate, useDNSCredentials, useUpdateCertificate } from '@/api/certificates'
import { ApiError } from '@/api/http'
import { fmtTime } from '@/lib/format'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle, KpiCard } from '@/components/ui/card'
import { CopyButton } from '@/components/ui/copy-button'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  CertAlertBadges,
  CertSourceBadge,
} from '@/components/certificates/CertShared'
import { daysUntilExpiry, fmtDateOnly } from '@/components/certificates/certUtils'
import {
  DeleteCertDialog,
  EditCertDialog,
  RenewCertDialog,
} from '@/components/certificates/CertEditDialogs'

export function CertificateDetailPage({ certificateId }: { certificateId: number }) {
  const navigate = useNavigate()
  const certQ = useCertificate(certificateId)
  const dnsQ = useDNSCredentials()
  const updateMut = useUpdateCertificate(certificateId)

  const [editOpen, setEditOpen] = useState(false)
  const [renewOpen, setRenewOpen] = useState(false)
  const [deleteOpen, setDeleteOpen] = useState(false)

  const cert = certQ.data
  const dnsCred = (dnsQ.data ?? []).find((d) => d.id === cert?.dns_credential_id)

  if (certQ.isLoading) {
    return (
      <div className="flex flex-col gap-5">
        <Skeleton className="h-10 w-64" />
        <div className="grid grid-cols-2 gap-3 md:gap-4 lg:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-24 w-full" />
          ))}
        </div>
        <Skeleton className="h-56 w-full" />
      </div>
    )
  }

  if (certQ.isError || !cert) {
    const isNotFound =
      (certQ.error instanceof ApiError && certQ.error.status === 404) || (!certQ.isError && !cert)
    if (isNotFound) {
      return (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<ShieldCheck />}
              title="证书不存在"
              description="该证书可能已被删除，或访问的链接无效。"
              action={
                <Button variant="outline" onClick={() => void navigate({ to: '/certificates' })}>
                  返回证书库
                </Button>
              }
            />
          </CardContent>
        </Card>
      )
    }
    return (
      <ErrorState
        title="加载证书详情失败"
        message={certQ.error instanceof Error ? certQ.error.message : '请稍后重试'}
        onRetry={() => void certQ.refetch()}
      />
    )
  }

  const days = daysUntilExpiry(cert.not_after)
  const expiryAccent: 'destructive' | 'warning' | 'success' =
    days <= 14 ? 'destructive' : days <= 30 ? 'warning' : 'success'

  const handleToggleAutoRenew = async () => {
    try {
      await updateMut.mutateAsync({ auto_renew: !cert.auto_renew })
      toast.success(cert.auto_renew ? '已关闭自动续期' : '已开启自动续期')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '切换自动续期状态失败')
    }
  }

  return (
    <div className="flex flex-col gap-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="mb-1.5">
            <Link
              to="/certificates"
              className="inline-flex items-center gap-1 text-[12.5px] font-medium text-muted-foreground no-underline hover:text-foreground"
            >
              <ArrowLeft className="size-3.5" />
              返回证书库
            </Link>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">{cert.name}</h1>
            <CertSourceBadge source={cert.source} />
            <CertAlertBadges expiringSoon={cert.expiring_soon} needsReentry={cert.needs_reentry} />
          </div>
          <p className="mt-1 text-[13px] text-muted-foreground">
            签发机构：{cert.issuer || '—'} · 创建于 {fmtTime(cert.created_at)}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {cert.source === 'acme' && (
            <Button
              variant="default"
              size="sm"
              disabled={cert.needs_reentry}
              onClick={() => setRenewOpen(true)}
            >
              <RefreshCw />
              立即续期
            </Button>
          )}
          <Button variant="outline" size="sm" onClick={() => setEditOpen(true)}>
            <Pencil />
            编辑 / 替换
          </Button>
          <Button variant="destructive-outline" size="sm" onClick={() => setDeleteOpen(true)}>
            <Trash2 />
            删除
          </Button>
        </div>
      </div>

      {/* Warning Banners */}
      {cert.needs_reentry && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-destructive-border bg-destructive-soft px-4 py-3 text-[13px] text-destructive">
          <div className="flex items-start gap-2.5">
            <KeyRound className="mt-0.5 size-4 shrink-0" />
            <div>
              <div className="font-semibold">私钥需要重新录入</div>
              <div className="mt-0.5 text-[12.5px]">
                主控密钥已变化，当前加密私钥无法解密。请点击「编辑 / 替换」重新上传证书与私钥。
              </div>
            </div>
          </div>
          <Button size="xs" variant="destructive" onClick={() => setEditOpen(true)}>
            立即替换证书
          </Button>
        </div>
      )}

      {cert.last_error && (
        <div className="flex items-start gap-2.5 rounded-[10px] border border-destructive-border bg-destructive-soft px-4 py-3 text-[13px] text-destructive">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <div className="min-w-0">
            <div className="font-semibold">最近一次续期失败（连续失败 {cert.renew_failures} 次）</div>
            <div className="mt-0.5 break-all font-mono text-[12px]">{cert.last_error}</div>
          </div>
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-3 md:gap-4 lg:grid-cols-4">
        <KpiCard
          label="有效期剩余"
          value={days <= 0 ? '已过期' : `${days} 天`}
          badge={
            <Badge variant={expiryAccent}>
              {days <= 0 ? '已过期' : days <= 14 ? '紧急' : days <= 30 ? '即将过期' : '正常'}
            </Badge>
          }
          meta={`到期日期 ${fmtDateOnly(cert.not_after)}`}
        />
        <KpiCard
          label="引用入站"
          value={cert.inbounds.length}
          badge={<Badge variant="teal">热下发</Badge>}
          meta={cert.inbounds.length > 0 ? '替换或续期自动热下发' : '暂未被入站引用'}
        />
        <KpiCard
          label="自动续期"
          value={cert.source === 'acme' ? (cert.auto_renew ? '已开启' : '已关闭') : '不适用'}
          badge={
            cert.source === 'acme' ? (
              <Badge variant={cert.auto_renew ? 'success' : 'default'}>
                {cert.auto_renew ? 'ON' : 'OFF'}
              </Badge>
            ) : undefined
          }
          meta={
            cert.source === 'acme'
              ? cert.next_renew_at
                ? `下次检查 ${fmtDateOnly(cert.next_renew_at)}`
                : '到期前 30 天自动续期'
              : '仅 ACME 证书支持'
          }
        />
        <KpiCard
          label="涵盖域名数"
          value={cert.domains.length}
          meta={cert.domains[0] ?? '—'}
        />
      </div>

      {/* Metadata & Renewal Info */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>证书信息</CardTitle>
            <CardDescription>X.509 主题备用名（SAN）、有效期与 SHA-256 指纹</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4 text-[13px]">
            <div>
              <div className="mb-1.5 text-[12px] font-medium text-muted-foreground">涵盖域名（SAN）</div>
              <div className="flex flex-wrap gap-1.5">
                {cert.domains.length > 0 ? (
                  cert.domains.map((d) => (
                    <span
                      key={d}
                      className="tabular-mono rounded-[6px] border border-border bg-muted px-2 py-0.5 text-[12.5px] font-medium text-foreground"
                    >
                      {d}
                    </span>
                  ))
                ) : (
                  <span className="text-muted-subtle">—</span>
                )}
              </div>
            </div>

            <div>
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <span className="text-[12px] font-medium text-muted-foreground">SHA-256 指纹</span>
                {cert.fingerprint_sha256 && (
                  <CopyButton value={cert.fingerprint_sha256} label="证书指纹" />
                )}
              </div>
              <div className="tabular-mono break-all rounded-[6px] border border-border bg-muted/60 px-3 py-2 text-[12px] text-foreground">
                {cert.fingerprint_sha256 || '—'}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 border-t border-border pt-3">
              <div>
                <div className="text-[12px] text-muted-foreground">生效时间（Not Before）</div>
                <div className="tabular-mono mt-0.5 font-medium text-foreground">
                  {fmtTime(cert.not_before)}
                </div>
              </div>
              <div>
                <div className="text-[12px] text-muted-foreground">到期时间（Not After）</div>
                <div className="tabular-mono mt-0.5 font-medium text-foreground">
                  {fmtTime(cert.not_after)}
                </div>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>续期与维护状态</CardTitle>
            <CardDescription>自动续期开关、关联 DNS 凭据与续期记录</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3.5 text-[13px]">
            {cert.source === 'acme' && (
              <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/40 px-3.5 py-2.5">
                <div>
                  <div className="font-medium text-foreground">自动续期</div>
                  <div className="text-[12px] text-muted-foreground">
                    开启后到期前 30 天自动通过 DNS-01 续期
                  </div>
                </div>
                <Button
                  size="xs"
                  variant={cert.auto_renew ? 'default' : 'outline'}
                  disabled={updateMut.isPending}
                  onClick={() => void handleToggleAutoRenew()}
                >
                  {cert.auto_renew ? '已开启（点击关闭）' : '已关闭（点击开启）'}
                </Button>
              </div>
            )}

            <div className="grid grid-cols-2 gap-3">
              <div>
                <div className="text-[12px] text-muted-foreground">关联 DNS 凭据</div>
                <div className="mt-0.5 font-medium text-foreground">
                  {dnsCred
                    ? `${dnsCred.name} (${dnsCred.provider})`
                    : cert.dns_credential_id > 0
                      ? `凭据 #${cert.dns_credential_id}`
                      : '—'}
                </div>
              </div>
              <div>
                <div className="text-[12px] text-muted-foreground">连续续期失败次数</div>
                <div className="tabular-mono mt-0.5 font-medium text-foreground">
                  {cert.renew_failures}
                </div>
              </div>
              <div>
                <div className="text-[12px] text-muted-foreground">上次续期时间</div>
                <div className="tabular-mono mt-0.5 font-medium text-foreground">
                  {cert.last_renew_at ? fmtTime(cert.last_renew_at) : '—'}
                </div>
              </div>
              <div>
                <div className="text-[12px] text-muted-foreground">下次计划续期</div>
                <div className="tabular-mono mt-0.5 font-medium text-foreground">
                  {cert.next_renew_at ? fmtTime(cert.next_renew_at) : '—'}
                </div>
              </div>
            </div>

            <div className="border-t border-border pt-3 text-[12px] text-muted-foreground">
              最后更新：{fmtTime(cert.updated_at)}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Referencing Inbounds */}
      <Card>
        <CardHeader>
          <CardTitle>引用此证书的入站（{cert.inbounds.length}）</CardTitle>
          <CardDescription>
            以下入站已绑定本证书；证书续期或替换后将自动触发对应节点配置热重载。
          </CardDescription>
        </CardHeader>
        {cert.inbounds.length === 0 ? (
          <CardContent className="p-0">
            <EmptyState
              icon={<Inbox />}
              title="暂无入站引用此证书"
              description="在节点入站配置中选择 TLS 证书库即可关联本证书。"
            />
          </CardContent>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>入站 Tag</TableHead>
                <TableHead>所属节点</TableHead>
                <TableHead>协议</TableHead>
                <TableHead>端口</TableHead>
                <TableHead className="text-right">详情</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {cert.inbounds.map((ref) => (
                <TableRow key={ref.inbound_id}>
                  <TableCell className="tabular-mono font-semibold text-foreground">{ref.tag}</TableCell>
                  <TableCell>
                    <Link
                      to="/nodes/$nodeId"
                      params={{ nodeId: String(ref.node_id) }}
                      className="text-foreground-secondary no-underline hover:text-primary-ink hover:underline"
                    >
                      {ref.node_name}
                    </Link>
                  </TableCell>
                  <TableCell>
                    <ProtocolBadge protocol={ref.protocol} />
                  </TableCell>
                  <TableCell className="tabular-mono">{ref.port}</TableCell>
                  <TableCell className="text-right">
                    <Link
                      to="/inbounds/$inboundId"
                      params={{ inboundId: String(ref.inbound_id) }}
                      className="inline-flex items-center gap-1 text-[12.5px] font-medium text-primary-ink no-underline hover:underline"
                    >
                      查看入站
                      <ExternalLink className="size-3.5" />
                    </Link>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Card>

      {/* Dialogs */}
      <EditCertDialog cert={cert} open={editOpen} onOpenChange={setEditOpen} />
      <RenewCertDialog cert={cert} open={renewOpen} onOpenChange={setRenewOpen} />
      <DeleteCertDialog
        cert={cert}
        open={deleteOpen}
        onOpenChange={setDeleteOpen}
        onDeleted={() => void navigate({ to: '/certificates' })}
      />
    </div>
  )
}
