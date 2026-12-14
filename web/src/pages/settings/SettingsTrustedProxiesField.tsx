import { useState } from 'react'
import type { UseFormReturn } from 'react-hook-form'
import { AlertTriangle, ChevronDown, ChevronRight, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import type { SessionItem } from '@/api/sessions'
import {
  useUpdateCloudflareIPs,
  type CloudflareIPsInterval,
  type SettingsDTO,
} from '@/api/settings'
import { fmtTime } from '@/lib/format'
import { isPrivateOrLoopbackIP } from '@/lib/nodeAddress'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import type { SettingsFormValues } from './settingsFormSchema'

const CF_INTERVAL_OPTIONS: Array<{ value: CloudflareIPsInterval; label: string }> = [
  { value: 'daily', label: '每天自动更新' },
  { value: 'weekly', label: '每周自动更新' },
  { value: 'off', label: '关闭自动更新' },
]

export function SettingsTrustedProxiesField({
  settingsForm,
  settingsData,
  currentSession,
}: {
  settingsForm: UseFormReturn<SettingsFormValues>
  settingsData?: SettingsDTO
  currentSession?: SessionItem
}) {
  const [showDetectedProxies, setShowDetectedProxies] = useState(false)
  const [showCfCidrs, setShowCfCidrs] = useState(false)

  const updateCFMut = useUpdateCloudflareIPs()

  const trustedProxiesAutoVal = settingsForm.watch('trusted_proxies_auto')
  const trustedProxiesCFVal = settingsForm.watch('trusted_proxies_cloudflare')
  const cfIntervalVal = settingsForm.watch('cloudflare_ips_interval')

  const savedTrustedProxies = settingsData?.trusted_proxies ?? []
  const savedTrustedProxiesAuto = settingsData?.trusted_proxies_auto ?? true
  const detectedProxies = settingsData?.trusted_proxies_detected ?? []
  const detectedDocker = detectedProxies.filter((p) => p.source === 'docker')
  const detectedCF = detectedProxies.filter((p) => p.source === 'cloudflare')

  const cfInfo = settingsData?.cloudflare_ips
  const cfCidrs = cfInfo && cfInfo.cidrs.length > 0 ? cfInfo.cidrs : detectedCF.map((d) => d.cidr)
  const cfCount = cfInfo ? cfInfo.count || cfCidrs.length : cfCidrs.length
  const cfIPv4Count = cfInfo?.ipv4_count ?? cfCidrs.filter((c) => !c.includes(':')).length
  const cfIPv6Count = cfInfo?.ipv6_count ?? cfCidrs.filter((c) => c.includes(':')).length
  const cfSourceLabel = cfInfo?.source === 'online' ? '在线更新' : '内置列表'

  const showRealIPHint = Boolean(
    currentSession?.ip &&
      isPrivateOrLoopbackIP(currentSession.ip) &&
      !savedTrustedProxiesAuto &&
      savedTrustedProxies.length === 0,
  )

  const handleUpdateCFNow = async () => {
    try {
      const res = await updateCFMut.mutateAsync()
      if (res.changed) {
        toast.success(
          `Cloudflare 回源 IP 已更新（共 ${res.count} 段，新增 ${res.added.length} / 移除 ${res.removed.length}）`,
        )
      } else {
        toast.success(`Cloudflare 回源 IP 已核对完成，内容无变化（共 ${res.count} 段）`)
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '更新 Cloudflare 回源 IP 失败')
    }
  }

  return (
    <div className="flex flex-col gap-2.5 rounded-[8px] border border-border bg-muted/30 p-3">
      {showRealIPHint && currentSession && (
        <div className="flex items-start gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-2 text-[12px] text-warning-ink">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <div>
            当前会话记录的 IP 为内网/回环地址（
            <span className="tabular-mono font-semibold">{currentSession.ip}</span>
            ），且自动识别已关闭、额外可信地址为空，导致审计日志、登录会话与登录限流均按该内网 IP 统计。
            建议开启下方自动识别或填写实际反代网段，保存后立即生效。
          </div>
        </div>
      )}

      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="text-[13px] font-semibold text-foreground">
            自动信任本机 / 容器网桥
          </div>
          <div className="text-[12px] text-muted-foreground">
            开启后仅自动信任回环地址与本机 Docker / 容器网桥网段（不再纳入宿主机普通私网网卡），保存后立即热生效
          </div>
        </div>
        <Switch
          checked={trustedProxiesAutoVal}
          onChange={(next) =>
            settingsForm.setValue('trusted_proxies_auto', next, {
              shouldDirty: true,
            })
          }
          ariaLabel="自动信任本机 / 容器网桥"
        />
      </div>

      {trustedProxiesAutoVal && (
        <div className="flex flex-col gap-2 border-t border-border/70 pt-2">
          <button
            type="button"
            onClick={() => setShowDetectedProxies((v) => !v)}
            className="inline-flex w-fit cursor-pointer items-center gap-1 text-[12px] font-medium text-muted-foreground hover:text-foreground"
          >
            {showDetectedProxies ? (
              <ChevronDown className="size-3.5" />
            ) : (
              <ChevronRight className="size-3.5" />
            )}
            <span>查看已自动识别的容器网桥网段（{detectedDocker.length} 段）</span>
          </button>

          {showDetectedProxies && (
            <div className="flex flex-col gap-1 rounded-[8px] border border-border bg-card px-3 py-2.5 text-[12px]">
              <span className="font-medium text-foreground-secondary">
                Docker / 容器网桥子网
              </span>
              {detectedDocker.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {detectedDocker.map((d) => (
                    <span
                      key={d.cidr}
                      className="tabular-mono rounded-[6px] border border-border bg-muted px-2 py-0.5 text-[11.5px] text-foreground"
                    >
                      {d.cidr}
                    </span>
                  ))}
                </div>
              ) : (
                <span className="text-[11.5px] text-muted-foreground">
                  未检测到容器网桥子网
                </span>
              )}
            </div>
          )}
        </div>
      )}

      <div
        className="flex flex-col gap-2 border-t border-border/70 pt-2.5"
        data-testid="cloudflare-trusted-proxies-section"
      >
        <div className="flex items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[13px] font-semibold text-foreground">
                信任 Cloudflare 回源
              </span>
              <Badge variant={cfInfo?.source === 'online' ? 'success' : 'default'}>
                {cfSourceLabel}
              </Badge>
              <span className="tabular-mono text-[11.5px] text-muted-foreground">
                共 {cfCount} 段（IPv4 {cfIPv4Count} / IPv6 {cfIPv6Count}）
              </span>
            </div>
            <div className="mt-0.5 text-[12px] text-muted-foreground">
              开启后信任 Cloudflare 官方回源网段的 X-Forwarded-For，默认关闭；未开启时后台仍可按周期自动更新列表，开关打开后直接使用最新网段。
            </div>
          </div>
          <Switch
            checked={trustedProxiesCFVal}
            onChange={(next) =>
              settingsForm.setValue('trusted_proxies_cloudflare', next, {
                shouldDirty: true,
              })
            }
            ariaLabel="信任 Cloudflare 回源"
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-card px-3 py-2 text-[12px]">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-muted-foreground">
            <span>
              上次检查：
              <span className="tabular-mono text-foreground">
                {cfInfo?.last_checked_at ? fmtTime(cfInfo.last_checked_at) : '未检查'}
              </span>
            </span>
            <span>
              上次变更：
              <span className="tabular-mono text-foreground">
                {cfInfo?.last_changed_at ? fmtTime(cfInfo.last_changed_at) : '暂无变更'}
              </span>
            </span>
          </div>

          <div className="flex items-center gap-2">
            <div className="w-[138px]">
              <Select
                ariaLabel="Cloudflare 回源 IP 更新周期"
                value={cfIntervalVal}
                onChange={(val) =>
                  settingsForm.setValue(
                    'cloudflare_ips_interval',
                    val as CloudflareIPsInterval,
                    { shouldDirty: true },
                  )
                }
                options={CF_INTERVAL_OPTIONS}
              />
            </div>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={updateCFMut.isPending}
              onClick={handleUpdateCFNow}
            >
              <RefreshCw
                className={updateCFMut.isPending ? 'size-3.5 animate-spin' : 'size-3.5'}
              />
              <span>{updateCFMut.isPending ? '更新中…' : '立即更新'}</span>
            </Button>
          </div>
        </div>

        {cfInfo?.last_error && (
          <div className="flex items-start gap-2 rounded-[8px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <div className="min-w-0 break-words">
              <span className="font-medium">最近一次更新失败（已保留上一次有效列表）：</span>
              <span className="tabular-mono">{cfInfo.last_error}</span>
            </div>
          </div>
        )}

        {trustedProxiesCFVal && (
          <div className="flex items-start gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-2 text-[12px] text-warning-ink">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <div>
              需在防火墙只放行 Cloudflare IP 到源站，否则任何人可借 Cloudflare 伪造来源 IP。
            </div>
          </div>
        )}

        <div>
          <button
            type="button"
            onClick={() => setShowCfCidrs((v) => !v)}
            className="inline-flex w-fit cursor-pointer items-center gap-1 text-[12px] font-medium text-muted-foreground hover:text-foreground"
          >
            {showCfCidrs ? (
              <ChevronDown className="size-3.5" />
            ) : (
              <ChevronRight className="size-3.5" />
            )}
            <span>
              查看 Cloudflare 官方回源网段（{cfSourceLabel} · {cfCount} 段）
            </span>
          </button>
          {showCfCidrs && (
            <div className="mt-1.5 flex flex-wrap gap-1.5 rounded-[8px] border border-border bg-card p-2.5">
              {cfCidrs.map((cidr) => (
                <span
                  key={cidr}
                  className="tabular-mono rounded-[6px] border border-border bg-muted px-2 py-0.5 text-[11.5px] text-muted-foreground"
                >
                  {cidr}
                </span>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="flex flex-col gap-1.5 border-t border-border/70 pt-2.5">
        <Label htmlFor="s-trusted-proxies">额外可信地址（CIDR，逗号分隔）</Label>
        <Input
          id="s-trusted-proxies"
          className="tabular-mono"
          placeholder="例如：203.0.113.10/32, 10.0.1.0/24（留空仅使用上方自动识别）"
          {...settingsForm.register('trusted_proxies_text')}
        />
        <span className="text-[12px] text-muted-foreground">
          用于补充其它自建反代/CDN 来源网段；仅可信来源的 X-Real-IP / X-Forwarded-For 会被采信，保存后立即生效
        </span>
      </div>
    </div>
  )
}
