import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Link } from '@tanstack/react-router'
import { AlertTriangle, Info, Radar, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { useCertificates } from '@/api/certificates'
import { useGenerateRealityKeypair } from '@/api/inbounds'
import { useNodes } from '@/api/nodes'
import { ApiError } from '@/api/http'
import { Button } from '@/components/ui/button'
import { CopyButton } from '@/components/ui/copy-button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { MaskedSecret } from '@/components/ui/masked-secret'
import { Select } from '@/components/ui/select'
import { cn } from '@/lib/utils'
import type { SectionProps } from '../types'
import { RealityProbeDialog } from './RealityProbeDialog'

function parseDomainList(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean)
}

function extractHostFromDest(dest: string): string {
  const s = dest.trim()
  if (!s) return ''
  if (s.startsWith('[')) {
    const end = s.indexOf(']')
    return end > 1 ? s.slice(1, end) : s
  }
  const idx = s.lastIndexOf(':')
  return idx > 0 ? s.slice(0, idx) : s
}

function isDomainCoveredByCert(sni: string, certDomains: string[]): boolean {
  const target = sni.trim().toLowerCase().replace(/\.$/, '')
  if (!target) return false
  for (const rawPattern of certDomains) {
    const pat = rawPattern.trim().toLowerCase().replace(/\.$/, '')
    if (!pat) continue
    if (pat === target) return true
    if (pat.startsWith('*.')) {
      const suffix = pat.slice(1) // ".example.com"
      if (target.endsWith(suffix)) {
        const prefix = target.slice(0, target.length - suffix.length)
        if (prefix.length > 0 && !prefix.includes('.')) return true
      }
    }
  }
  return false
}

export function RealitySecuritySection({
  form,
  isEdit,
  slotAfterShortIds,
}: SectionProps & { slotAfterShortIds?: ReactNode }) {
  const [probeOpen, setProbeOpen] = useState(false)
  // 编辑已有入站时视为已保存值，绝不自动改动；新建态记录用户是否手动编辑过 SNI
  const sniManualRef = useRef<boolean>(Boolean(isEdit))
  const keypairMut = useGenerateRealityKeypair()
  const nodeId = form.watch('nodeId')
  const mode = form.watch('reality.mode')
  const certId = form.watch('reality.certId')
  const dest = form.watch('reality.dest')
  const serverNames = form.watch('reality.serverNames')
  const shortIds = form.watch('reality.shortIds')
  const privateKey = form.watch('reality.privateKey')
  const publicKey = form.watch('reality.publicKey')
  const decoyMode = form.watch('reality.decoyMode')
  const decoyStaticDir = form.watch('reality.decoyStaticDir')
  const decoyUpstream = form.watch('reality.decoyUpstream')
  const realityErrors = form.formState.errors.reality

  const nodesQ = useNodes()
  const selectedNode = useMemo(
    () => (nodeId > 0 ? (nodesQ.data ?? []).find((n) => n.id === nodeId) ?? null : null),
    [nodesQ.data, nodeId],
  )
  const missingDecoyV2 = useMemo(() => {
    if (!selectedNode) return false
    const caps = selectedNode.capabilities ?? []
    return selectedNode.online && !caps.includes('decoy.v2')
  }, [selectedNode])

  const certsQ = useCertificates({ enabled: mode === 'self' })
  const certs = useMemo(() => certsQ.data ?? [], [certsQ.data])
  const selectedCert = useMemo(
    () => (certId ? certs.find((c) => c.id === certId) ?? null : null),
    [certs, certId],
  )

  const selectableDomains = useMemo(() => {
    if (!selectedCert) return []
    return selectedCert.domains.filter((d) => !d.startsWith('*.'))
  }, [selectedCert])

  const hasWildcard = useMemo(
    () => Boolean(selectedCert?.domains.some((d) => d.startsWith('*.'))),
    [selectedCert],
  )

  const activeServerNames = useMemo(() => parseDomainList(serverNames), [serverNames])

  const uncoveredDomains = useMemo(() => {
    if (mode !== 'self' || !selectedCert || activeServerNames.length === 0) return []
    return activeServerNames.filter((d) => !isDomainCoveredByCert(d, selectedCert.domains))
  }, [mode, selectedCert, activeServerNames])

  useEffect(() => {
    if (mode !== 'self' || !selectedCert) return
    if (uncoveredDomains.length > 0) {
      form.setError('reality.serverNames', {
        type: 'manual',
        message: `以下 SNI 未被所选证书覆盖：${uncoveredDomains.join('、')}（证书覆盖：${selectedCert.domains.join('、')}）`,
      })
    } else if (form.formState.errors.reality?.serverNames?.type === 'manual') {
      form.clearErrors('reality.serverNames')
    }
  }, [mode, selectedCert, uncoveredDomains, form])

  const handleModeChange = (nextMode: 'other' | 'self') => {
    if (nextMode === mode) return
    form.setValue('reality.mode', nextMode, { shouldDirty: true })
    if (nextMode === 'self') {
      form.clearErrors('reality.dest')
      if (!isEdit && !sniManualRef.current) {
        const nextSni = selectedCert ? selectableDomains.join(', ') : ''
        form.setValue('reality.serverNames', nextSni, { shouldDirty: true })
        form.clearErrors('reality.serverNames')
      }
    } else {
      form.setValue('reality.certId', null, { shouldDirty: true })
      form.clearErrors(['reality.certId', 'reality.serverNames'])
      let nextDest = form.getValues('reality.dest').trim()
      if (!nextDest) {
        nextDest = 'www.microsoft.com:443'
        form.setValue('reality.dest', nextDest, { shouldDirty: true })
      }
      if (!isEdit && !sniManualRef.current) {
        form.setValue('reality.serverNames', extractHostFromDest(nextDest), { shouldDirty: true })
      }
    }
  }

  const handleSelectCert = (nextCertIdStr: string) => {
    const id = Number(nextCertIdStr)
    if (!Number.isInteger(id) || id <= 0) {
      form.setValue('reality.certId', null, { shouldDirty: true })
      return
    }
    form.setValue('reality.certId', id, { shouldDirty: true })
    form.clearErrors(['reality.certId', 'reality.serverNames'])
    const c = certs.find((item) => item.id === id)
    if (c && c.domains.length > 0) {
      const concrete = c.domains.filter((d) => !d.startsWith('*.'))
      // 切换证书时直接以新证书覆盖的非通配符域名替换 SNI；纯通配符证书清空并提示用户手动填写具体子域名
      sniManualRef.current = false
      form.setValue('reality.serverNames', concrete.join(', '), { shouldDirty: true })
    }
  }

  const toggleCertDomain = (domain: string) => {
    const cur = parseDomainList(form.getValues('reality.serverNames'))
    const exists = cur.includes(domain)
    const next = exists ? cur.filter((d) => d !== domain) : [...cur, domain]
    sniManualRef.current = true
    form.setValue('reality.serverNames', next.join(', '), { shouldDirty: true })
    form.clearErrors('reality.serverNames')
  }

  const handleGenKeypair = async () => {
    try {
      const kp = await keypairMut.mutateAsync()
      form.setValue('reality.privateKey', kp.private_key, { shouldDirty: true })
      form.setValue('reality.publicKey', kp.public_key)
      form.clearErrors('reality.privateKey')
      toast.success('已生成新的 X25519 密钥对')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '生成密钥对失败')
    }
  }

  return (
    <>
      <div className="flex flex-col gap-1.5 sm:col-span-2">
        <Label>目标网站模式</Label>
        <div className="inline-flex max-w-full flex-wrap rounded-[7px] border border-border bg-muted/60 p-0.5">
          <button
            type="button"
            onClick={() => handleModeChange('other')}
            className={cn(
              'rounded-[5px] px-3 py-1 text-[12.5px] font-medium transition-colors cursor-pointer',
              mode === 'other'
                ? 'bg-card text-foreground shadow-xs'
                : 'text-muted-foreground hover:text-foreground',
            )}
          >
            偷别人（默认）
          </button>
          <button
            type="button"
            onClick={() => handleModeChange('self')}
            className={cn(
              'rounded-[5px] px-3 py-1 text-[12.5px] font-medium transition-colors cursor-pointer',
              mode === 'self'
                ? 'bg-card text-foreground shadow-xs'
                : 'text-muted-foreground hover:text-foreground',
            )}
          >
            偷自己（本机诱饵站点）
          </button>
        </div>
      </div>

      {mode === 'self' ? (
        <>
          <div className="flex flex-col gap-1.5 sm:col-span-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Label>选择证书（来自证书管理）</Label>
              <Link
                to="/certificates"
                className="text-[12px] font-medium text-primary-ink hover:underline"
              >
                去证书管理签发/上传
              </Link>
            </div>
            <Select
              value={certId ? String(certId) : ''}
              onChange={handleSelectCert}
              placeholder={certsQ.isLoading ? '加载证书列表...' : '选择一张有效证书'}
              options={certs.map((c) => {
                const expired = c.not_after > 0 && c.not_after * 1000 < Date.now()
                const domainSummary = c.domains.slice(0, 2).join(', ')
                return {
                  value: String(c.id),
                  label: `${c.name}${domainSummary ? ` (${domainSummary})` : ''}`,
                  disabled: expired || c.needs_reentry,
                  badge: expired ? '已过期' : c.needs_reentry ? '需重录' : c.expiring_soon ? '即将过期' : undefined,
                }
              })}
              className="w-full"
            />
            {realityErrors?.certId?.message && (
              <p className="text-[12px] text-destructive">{realityErrors.certId.message}</p>
            )}
            <div className="flex items-start gap-2 rounded-[7px] border border-info-border bg-info-soft px-3 py-2 text-[12px] text-info">
              <Info className="mt-0.5 size-3.5 shrink-0" />
              <span>
                域名需解析到本节点，Agent 会在回环地址启动内置 Caddy v2 风格诱饵站点（支持 TLS 1.2/1.3 与 HTTP/2、HTTP/1.1，不对外暴露端口），证书到期续签后自动重新下发。
              </span>
            </div>
          </div>

          <div className="flex flex-col gap-2 sm:col-span-2">
            <Label>诱饵站点内容</Label>
            <div className="inline-flex max-w-full flex-wrap rounded-[7px] border border-border bg-muted/60 p-0.5">
              {(
                [
                  { id: 'default', label: '默认（Caddy 空站点）' },
                  { id: 'static', label: '静态目录' },
                  { id: 'proxy', label: '反向代理' },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => {
                    form.setValue('reality.decoyMode', opt.id, { shouldDirty: true })
                    form.clearErrors(['reality.decoyStaticDir', 'reality.decoyUpstream'])
                  }}
                  className={cn(
                    'rounded-[5px] px-3 py-1 text-[12.5px] font-medium transition-colors cursor-pointer',
                    decoyMode === opt.id
                      ? 'bg-card text-foreground shadow-xs'
                      : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  {opt.label}
                </button>
              ))}
            </div>
            {decoyMode === 'default' && (
              <p className="m-0 text-[12px] text-muted-foreground">
                与 Caddy v2 未配置站点时一致：返回 200 空响应与 Server: Caddy 头，不暴露任何代理特征。
              </p>
            )}
            {decoyMode === 'static' && (
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ib-decoy-static-dir">节点上的静态目录（绝对路径）</Label>
                <Input
                  id="ib-decoy-static-dir"
                  className="tabular-mono"
                  value={decoyStaticDir}
                  onChange={(e) => form.setValue('reality.decoyStaticDir', e.target.value, { shouldDirty: true })}
                  placeholder="/var/www/decoy"
                />
                <p className="m-0 text-[12px] text-muted-foreground">
                  只读托管节点本地目录，优先返回 index.html，关闭目录列表并阻止路径/符号链接逃逸。
                </p>
                {realityErrors?.decoyStaticDir?.message && (
                  <p className="m-0 text-[12px] text-destructive">{realityErrors.decoyStaticDir.message}</p>
                )}
              </div>
            )}
            {decoyMode === 'proxy' && (
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ib-decoy-upstream">上游地址（http:// 或 https://）</Label>
                <Input
                  id="ib-decoy-upstream"
                  className="tabular-mono"
                  value={decoyUpstream}
                  onChange={(e) => form.setValue('reality.decoyUpstream', e.target.value, { shouldDirty: true })}
                  placeholder="http://127.0.0.1:8080 或 https://example.com"
                />
                <p className="m-0 text-[12px] text-muted-foreground">
                  反向代理本机服务或镜像外部站点：自动改写 Host/SNI、不发送代理头、统一响应头为 Server: Caddy（超时 10 秒，失败返回 502）。
                </p>
                {realityErrors?.decoyUpstream?.message && (
                  <p className="m-0 text-[12px] text-destructive">{realityErrors.decoyUpstream.message}</p>
                )}
              </div>
            )}
            {missingDecoyV2 && (
              <div className="flex items-start gap-2 rounded-[7px] border border-warning-border bg-warning-soft px-3 py-2 text-[12px] text-warning-ink">
                <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
                <span>
                  当前节点 Agent 尚未支持诱饵站点伪装改进（decoy.v2），升级 Agent 后将启用 Caddy v2 伪装及自定义内容模式；旧版 Agent 会自动回退为默认行为。
                </span>
              </div>
            )}
          </div>

          <div className="flex flex-col gap-1.5 sm:col-span-2">
            <Label htmlFor="ib-sni">允许的 SNI（必须被所选证书覆盖）</Label>
            {selectableDomains.length > 0 && (
              <div className="flex flex-wrap gap-2 py-0.5">
                {selectableDomains.map((dom) => {
                  const checked = activeServerNames.includes(dom)
                  return (
                    <label
                      key={dom}
                      className={cn(
                        'inline-flex cursor-pointer items-center gap-1.5 rounded-[6px] border px-2.5 py-1 text-[12px] tabular-mono transition-colors',
                        checked
                          ? 'border-primary/50 bg-primary-soft text-primary-ink'
                          : 'border-border bg-muted/40 text-foreground-secondary hover:bg-muted',
                      )}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleCertDomain(dom)}
                        className="size-3.5"
                      />
                      <span className="break-all">{dom}</span>
                    </label>
                  )
                })}
              </div>
            )}
            {hasWildcard && selectableDomains.length === 0 && (
              <p className="m-0 text-[12px] text-warning-ink">
                所选证书为通配符证书（{selectedCert?.domains.join('、')}），请手动填写具体子域名（例如{' '}
                {selectedCert?.domains[0]?.replace(/^\*\./, 'www.')}）。
              </p>
            )}
            <Input
              id="ib-sni"
              className="tabular-mono"
              value={serverNames}
              onChange={(e) => {
                sniManualRef.current = true
                form.setValue('reality.serverNames', e.target.value, { shouldDirty: true })
              }}
              placeholder={
                hasWildcard
                  ? '通配符证书可填写具体子域名，如 www.example.com（逗号分隔）'
                  : '选择证书后自动填入，或手动逗号分隔'
              }
            />
            {realityErrors?.serverNames?.message && (
              <p className="text-[12px] text-destructive">{realityErrors.serverNames.message}</p>
            )}
          </div>
        </>
      ) : (
        <>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ib-dest">回落目标网站</Label>
            <div className="flex items-center gap-1.5">
              <Input
                id="ib-dest"
                className="tabular-mono min-w-0 flex-1"
                value={dest}
                onChange={(e) => form.setValue('reality.dest', e.target.value)}
                placeholder="www.microsoft.com:443"
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setProbeOpen(true)}
                title="从节点实测候选伪装目标"
              >
                <Radar className="size-3.5" />
                检测
              </Button>
            </div>
            <p className="m-0 text-[11.5px] text-muted-foreground">
              支持外部网站或本机地址（如 127.0.0.1:8443，需自行在本机运行 TLS 1.3 + h2 网站）。
            </p>
            {realityErrors?.dest?.message && (
              <p className="text-[12px] text-destructive">{realityErrors.dest.message}</p>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ib-sni">允许的 SNI（逗号分隔）</Label>
            <Input
              id="ib-sni"
              className="tabular-mono"
              value={serverNames}
              onChange={(e) => {
                sniManualRef.current = true
                form.setValue('reality.serverNames', e.target.value, { shouldDirty: true })
              }}
              placeholder="www.microsoft.com, cdn.microsoft.com"
            />
            {realityErrors?.serverNames?.message && (
              <p className="text-[12px] text-destructive">{realityErrors.serverNames.message}</p>
            )}
          </div>
        </>
      )}

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ib-sid">ShortIDs（0–16 位偶数 hex，逗号分隔）</Label>
        <Input
          id="ib-sid"
          className="tabular-mono"
          value={shortIds}
          onChange={(e) => form.setValue('reality.shortIds', e.target.value)}
          placeholder="留空默认空串，最多 8 个"
        />
        {realityErrors?.shortIds?.message && (
          <p className="text-[12px] text-destructive">{realityErrors.shortIds.message}</p>
        )}
      </div>

      {slotAfterShortIds}

      <div className="flex flex-col gap-2 sm:col-span-2">
        <div className="flex items-center justify-between gap-2">
          <Label>X25519 密钥对</Label>
          <Button
            variant="outline"
            size="sm"
            onClick={() => void handleGenKeypair()}
            disabled={keypairMut.isPending}
          >
            <RefreshCw className={keypairMut.isPending ? 'animate-spin' : ''} />
            {keypairMut.isPending ? '生成中...' : '生成密钥对'}
          </Button>
        </div>

        {isEdit && privateKey ? (
          <MaskedSecret label="私钥（仅编辑态可见）" value={privateKey} />
        ) : (
          <Input
            className="tabular-mono"
            value={privateKey}
            onChange={(e) => form.setValue('reality.privateKey', e.target.value)}
            placeholder="点击右上角「生成密钥对」自动填充"
          />
        )}
        {realityErrors?.privateKey?.message && (
          <p className="text-[12px] text-destructive">{realityErrors.privateKey.message}</p>
        )}

        {publicKey && (
          <div className="flex items-center justify-between gap-2.5 rounded-[6px] border border-border bg-muted px-3 py-2">
            <div className="min-w-0">
              <div className="text-[11px] text-muted-foreground">公钥（供客户端配置）</div>
              <div className="tabular-mono mt-0.5 truncate text-[12px] text-foreground">
                {publicKey}
              </div>
            </div>
            <CopyButton value={publicKey} label="Reality 公钥" variant="ghost" size="xs" />
          </div>
        )}
      </div>

      {mode === 'other' && (
        <RealityProbeDialog
          open={probeOpen}
          onOpenChange={setProbeOpen}
          defaultNodeId={nodeId > 0 ? nodeId : undefined}
          currentDest={dest}
          onSelectTarget={(target, domain) => {
            form.setValue('reality.dest', target, { shouldDirty: true })
            form.setValue('reality.serverNames', domain, { shouldDirty: true })
            form.clearErrors(['reality.dest', 'reality.serverNames'])
          }}
        />
      )}
    </>
  )
}
