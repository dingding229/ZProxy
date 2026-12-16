import { useMemo, useState } from 'react'
import { Link, useNavigate, useSearch } from '@tanstack/react-router'
import {
  AlertTriangle,
  KeyRound,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
} from 'lucide-react'
import { useCertificates, useDNSCredentials } from '@/api/certificates'
import type { Certificate } from '@/api/types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, KpiCard } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { SegmentedControl, Tabs } from '@/components/ui/tabs'
import {
  CertAlertBadges,
  CertDomainsCell,
  CertExpiryDisplay,
  CertSourceBadge,
} from '@/components/certificates/CertShared'
import { daysUntilExpiry } from '@/components/certificates/certUtils'
import { CreateCertDialog } from '@/components/certificates/CreateCertDialog'
import {
  DeleteCertDialog,
  EditCertDialog,
  RenewCertDialog,
} from '@/components/certificates/CertEditDialogs'
import { DNSCredentialsSection } from '@/components/certificates/DNSCredentialsSection'
import { ACMESettingsSection } from '@/components/certificates/ACMESettingsSection'
import { useUrlParam, useUrlSearchParam } from '@/lib/useUrlParams'

type MainTab = 'certs' | 'dns' | 'acme'
type SourceFilter = 'all' | 'acme' | 'upload' | 'selfsigned'

export function CertificatesPage() {
  const navigate = useNavigate()
  const routeSearch = useSearch({ from: '/app/certificates' })
  const activeTab: MainTab = routeSearch.tab ?? 'certs'
  const setActiveTab = (next: MainTab) => {
    const nextSearch: { tab?: MainTab; q?: string; source?: 'acme' | 'upload' | 'selfsigned' } = {}
    if (next !== 'certs') nextSearch.tab = next
    if (routeSearch.q) nextSearch.q = routeSearch.q
    if (routeSearch.source) nextSearch.source = routeSearch.source
    void navigate({
      to: '/certificates',
      search: nextSearch,
      replace: true,
    })
  }
  const [search, setSearch, searchIme] = useUrlSearchParam('q')
  const [sourceFilter, setSourceFilter] = useUrlParam<SourceFilter>('source', 'all', [
    'all',
    'acme',
    'upload',
    'selfsigned',
  ] as const)

  const [createOpen, setCreateOpen] = useState(false)
  const [editingCert, setEditingCert] = useState<Certificate | null>(null)
  const [renewCert, setRenewCert] = useState<Certificate | null>(null)
  const [deletingCert, setDeletingCert] = useState<Certificate | null>(null)

  const certsQ = useCertificates({ refetchInterval: 30_000 })
  const dnsQ = useDNSCredentials()

  const certs = useMemo(() => certsQ.data ?? [], [certsQ.data])
  const dnsCount = dnsQ.data?.length ?? 0

  const expiringCount = useMemo(
    () => certs.filter((c) => c.expiring_soon || daysUntilExpiry(c.not_after) <= 30).length,
    [certs],
  )
  const reentryCount = useMemo(() => certs.filter((c) => c.needs_reentry).length, [certs])
  const totalInUse = useMemo(() => certs.reduce((sum, c) => sum + c.in_use_count, 0), [certs])
  const certsInUseCount = useMemo(() => certs.filter((c) => c.in_use_count > 0).length, [certs])

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return certs.filter((c) => {
      if (sourceFilter !== 'all' && c.source !== sourceFilter) return false
      if (q) {
        const hay = `${c.name} ${c.domains.join(' ')} ${c.issuer}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
  }, [certs, search, sourceFilter])

  return (
    <div className="flex flex-col gap-5">
      {/* Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">证书管理</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            统一管理 TLS 证书库、ACME DNS-01 自动签发与续期，替换或续期后自动热下发至关联服务器
          </p>
        </div>
        <Button variant="default" onClick={() => setCreateOpen(true)}>
          <Plus />
          新建证书
        </Button>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-3 md:gap-4 lg:grid-cols-4">
        <KpiCard
          label="证书总数"
          value={certs.length}
          meta={`${certs.filter((c) => c.source === 'acme').length} 个 ACME 自动托管`}
        />
        <KpiCard
          label="30 天内到期"
          value={expiringCount}
          badge={
            expiringCount > 0 ? (
              <Badge variant="warning">需关注</Badge>
            ) : (
              <Badge variant="success">健康</Badge>
            )
          }
          meta={expiringCount > 0 ? '请尽快续期或替换' : '全部处于健康有效期'}
        />
        <KpiCard
          label="需重新录入私钥"
          value={reentryCount}
          badge={reentryCount > 0 ? <Badge variant="destructive">待处理</Badge> : undefined}
          meta={reentryCount > 0 ? '密钥已变化，需重录' : '所有私钥均可正常解密'}
        />
        <KpiCard
          label="关联入站引用"
          value={totalInUse}
          meta={
            certsInUseCount > 0
              ? `被入站引用的证书：${certsInUseCount} 张`
              : '暂未被任何入站引用'
          }
        />
      </div>

      {/* Section Tabs */}
      <Tabs
        value={activeTab}
        onChange={setActiveTab}
        items={[
          { value: 'certs', label: '证书库', badge: certs.length },
          { value: 'dns', label: 'DNS 凭据', badge: dnsCount },
          { value: 'acme', label: 'ACME 设置' },
        ]}
      />

      {/* Tab 1: Certificates List */}
      {activeTab === 'certs' && (
        <>
          {certsQ.isLoading && certs.length === 0 ? (
            <Card>
              <CardContent className="flex flex-col gap-3">
                <Skeleton className="h-8 w-64" />
                {[0, 1, 2, 3].map((i) => (
                  <Skeleton key={i} className="h-12 w-full" />
                ))}
              </CardContent>
            </Card>
          ) : certsQ.isError ? (
            <ErrorState
              title="加载证书列表失败"
              message={certsQ.error instanceof Error ? certsQ.error.message : '请稍后重试'}
              onRetry={() => void certsQ.refetch()}
            />
          ) : certs.length === 0 ? (
            <Card>
              <CardContent className="p-0">
                <EmptyState
                  icon={<ShieldCheck />}
                  title="证书库为空"
                  description="上传已有 PEM 证书、生成自签证书，或配置 DNS 凭据通过 ACME 自动申请泛域名证书。"
                  action={
                    <Button variant="default" onClick={() => setCreateOpen(true)}>
                      <Plus />
                      新建第一张证书
                    </Button>
                  }
                />
              </CardContent>
            </Card>
          ) : (
            <Card>
              <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-border px-4 py-3 md:px-5">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative w-full sm:w-auto">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-subtle" />
                    <Input
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      {...searchIme}
                      placeholder="搜索名称、域名或签发机构..."
                      className="w-full pl-8 sm:w-[240px]"
                    />
                  </div>
                  <SegmentedControl
                    value={sourceFilter}
                    onChange={setSourceFilter}
                    items={[
                      { value: 'all', label: `全部 (${certs.length})` },
                      { value: 'acme', label: 'ACME' },
                      { value: 'upload', label: '上传' },
                      { value: 'selfsigned', label: '自签' },
                    ]}
                  />
                </div>
                <span className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground">
                  显示 {filtered.length} / {certs.length} 张证书
                </span>
              </div>

              {/* Desktop Table */}
              <div className="hidden md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>名称</TableHead>
                      <TableHead className="min-w-[180px]">域名</TableHead>
                      <TableHead className="w-[1%] whitespace-nowrap">来源</TableHead>
                      <TableHead className="w-[1%] whitespace-nowrap">到期时间</TableHead>
                      <TableHead className="w-[1%] whitespace-nowrap">状态标记</TableHead>
                      <TableHead className="w-[1%] whitespace-nowrap">引用入站</TableHead>
                      <TableHead className="w-[1%] whitespace-nowrap text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filtered.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={7} className="py-10 text-center text-muted-foreground">
                          没有匹配的证书
                        </TableCell>
                      </TableRow>
                    ) : (
                      filtered.map((c) => (
                        <TableRow
                          key={c.id}
                          className="cursor-pointer"
                          onClick={() =>
                            void navigate({
                              to: '/certificates/$certificateId',
                              params: { certificateId: String(c.id) },
                            })
                          }
                        >
                          <TableCell>
                            <div className="flex flex-col gap-0.5">
                              <Link
                                to="/certificates/$certificateId"
                                params={{ certificateId: String(c.id) }}
                                onClick={(e) => e.stopPropagation()}
                                className="font-semibold text-foreground no-underline hover:text-primary-ink hover:underline"
                              >
                                {c.name}
                              </Link>
                              {c.issuer && (
                                <span className="max-w-[180px] truncate text-[11px] text-muted-foreground" title={c.issuer}>
                                  {c.issuer}
                                </span>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="min-w-[180px] max-w-[280px]">
                            <CertDomainsCell domains={c.domains} />
                          </TableCell>
                          <TableCell className="w-[1%] whitespace-nowrap">
                            <div className="flex flex-col items-start gap-1">
                              <CertSourceBadge source={c.source} />
                              {c.source === 'acme' && (
                                <span className="text-[11px] text-muted-foreground">
                                  {c.auto_renew ? '自动续期：开' : '自动续期：关'}
                                </span>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="w-[1%] whitespace-nowrap">
                            <CertExpiryDisplay notAfter={c.not_after} />
                          </TableCell>
                          <TableCell className="w-[1%] whitespace-nowrap">
                            {c.needs_reentry || c.expiring_soon || c.last_error ? (
                              <div className="flex flex-col items-start gap-1">
                                <CertAlertBadges
                                  expiringSoon={c.expiring_soon}
                                  needsReentry={c.needs_reentry}
                                />
                                {c.last_error && (
                                  <Badge variant="destructive" title={c.last_error}>
                                    <AlertTriangle className="size-3" />
                                    续期异常
                                  </Badge>
                                )}
                              </div>
                            ) : (
                              <Badge variant="success">正常</Badge>
                            )}
                          </TableCell>
                          <TableCell className="w-[1%] whitespace-nowrap">
                            <span className="tabular-mono inline-flex items-center rounded-full border border-border bg-muted px-2 py-0.5 text-[12px] font-medium text-foreground">
                              {c.in_use_count}
                            </span>
                          </TableCell>
                          <TableCell className="w-[1%] whitespace-nowrap text-right" onClick={(e) => e.stopPropagation()}>
                            <div className="inline-flex flex-nowrap items-center justify-end gap-1">
                              <Button
                                size="xs"
                                variant="outline"
                                onClick={() =>
                                  void navigate({
                                    to: '/certificates/$certificateId',
                                    params: { certificateId: String(c.id) },
                                  })
                                }
                              >
                                详情
                              </Button>
                              {c.source === 'acme' && (
                                <Button
                                  size="xs"
                                  variant="outline"
                                  disabled={c.needs_reentry}
                                  onClick={() => setRenewCert(c)}
                                  title="立即续期"
                                >
                                  <RefreshCw />
                                  续期
                                </Button>
                              )}
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                onClick={() => setEditingCert(c)}
                                title="编辑 / 替换证书"
                                aria-label="编辑 / 替换证书"
                              >
                                <Pencil className="size-3.5" />
                              </Button>
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                                onClick={() => setDeletingCert(c)}
                                title="删除证书"
                                aria-label="删除证书"
                              >
                                <Trash2 className="size-3.5" />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </div>

              {/* Mobile Card List */}
              <div className="flex flex-col divide-y divide-border md:hidden">
                {filtered.length === 0 ? (
                  <div className="py-10 text-center text-[13px] text-muted-foreground">没有匹配的证书</div>
                ) : (
                  filtered.map((c) => (
                    <div key={c.id} className="flex flex-col gap-2.5 p-4">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <Link
                            to="/certificates/$certificateId"
                            params={{ certificateId: String(c.id) }}
                            className="block truncate text-[14px] font-semibold text-foreground no-underline hover:text-primary-ink"
                          >
                            {c.name}
                          </Link>
                          <div className="mt-1">
                            <CertDomainsCell domains={c.domains} />
                          </div>
                        </div>
                        <CertSourceBadge source={c.source} />
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <CertExpiryDisplay notAfter={c.not_after} compact />
                        <span className="tabular-mono text-[12px] text-muted-foreground">
                          引用 {c.in_use_count} 个入站
                        </span>
                      </div>

                      {(c.needs_reentry || c.expiring_soon || c.last_error) && (
                        <div className="flex flex-wrap items-center gap-1.5">
                          <CertAlertBadges
                            expiringSoon={c.expiring_soon}
                            needsReentry={c.needs_reentry}
                          />
                          {c.last_error && (
                            <Badge variant="destructive">
                              <KeyRound className="size-3" />
                              续期异常
                            </Badge>
                          )}
                        </div>
                      )}

                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        <Button
                          size="xs"
                          variant="outline"
                          onClick={() =>
                            void navigate({
                              to: '/certificates/$certificateId',
                              params: { certificateId: String(c.id) },
                            })
                          }
                        >
                          详情
                        </Button>
                        {c.source === 'acme' && (
                          <Button
                            size="xs"
                            variant="outline"
                            disabled={c.needs_reentry}
                            onClick={() => setRenewCert(c)}
                          >
                            <RefreshCw />
                            续期
                          </Button>
                        )}
                        <Button size="xs" variant="outline" onClick={() => setEditingCert(c)}>
                          <Pencil />
                          编辑
                        </Button>
                        <Button
                          size="xs"
                          variant="destructive-outline"
                          onClick={() => setDeletingCert(c)}
                        >
                          <Trash2 />
                          删除
                        </Button>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </Card>
          )}
        </>
      )}

      {/* Tab 2: DNS Credentials */}
      {activeTab === 'dns' && <DNSCredentialsSection />}

      {/* Tab 3: ACME Settings */}
      {activeTab === 'acme' && <ACMESettingsSection />}

      {/* Dialogs */}
      <CreateCertDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        onNavigateToDNS={() => setActiveTab('dns')}
      />
      <EditCertDialog
        cert={editingCert}
        open={Boolean(editingCert)}
        onOpenChange={(o) => {
          if (!o) setEditingCert(null)
        }}
      />
      <RenewCertDialog
        cert={renewCert}
        open={Boolean(renewCert)}
        onOpenChange={(o) => {
          if (!o) setRenewCert(null)
        }}
      />
      <DeleteCertDialog
        cert={deletingCert}
        open={Boolean(deletingCert)}
        onOpenChange={(o) => {
          if (!o) setDeletingCert(null)
        }}
      />
    </div>
  )
}
