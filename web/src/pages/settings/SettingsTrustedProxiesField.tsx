import { useState } from 'react'
import type { UseFormReturn } from 'react-hook-form'
import { AlertTriangle, ChevronDown, ChevronRight } from 'lucide-react'
import type { SessionItem } from '@/api/sessions'
import type { SettingsDTO } from '@/api/settings'
import { isPrivateOrLoopbackIP } from '@/lib/nodeAddress'
import { cn } from '@/lib/utils'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import type { SettingsFormValues } from './settingsFormSchema'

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

  const trustedProxiesAutoVal = settingsForm.watch('trusted_proxies_auto')
  const savedTrustedProxies = settingsData?.trusted_proxies ?? []
  const savedTrustedProxiesAuto = settingsData?.trusted_proxies_auto ?? true
  const detectedProxies = settingsData?.trusted_proxies_detected ?? []
  const detectedDocker = detectedProxies.filter((p) => p.source === 'docker')
  const detectedCF = detectedProxies.filter((p) => p.source === 'cloudflare')
  const showRealIPHint = Boolean(
    currentSession?.ip &&
      isPrivateOrLoopbackIP(currentSession.ip) &&
      !savedTrustedProxiesAuto &&
      savedTrustedProxies.length === 0,
  )

  return (
    <div className="flex flex-col gap-2.5 rounded-[9px] border border-border bg-muted/30 p-3">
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
            自动识别 Docker 网段与 Cloudflare IP 段
          </div>
          <div className="text-[12px] text-muted-foreground">
            开启后自动信任本机私有网卡子网（如容器网关）与 Cloudflare 官方边缘网段，保存后立即热生效
          </div>
        </div>
        <button
          type="button"
          role="switch"
          aria-checked={trustedProxiesAutoVal}
          onClick={() =>
            settingsForm.setValue('trusted_proxies_auto', !trustedProxiesAutoVal, {
              shouldDirty: true,
            })
          }
          className={cn(
            'relative inline-flex h-[22px] w-[38px] shrink-0 cursor-pointer items-center rounded-full transition-colors',
            trustedProxiesAutoVal ? 'bg-primary' : 'bg-border-strong',
          )}
        >
          <span
            className={cn(
              'inline-block size-4 rounded-full bg-white shadow transition-transform',
              trustedProxiesAutoVal ? 'translate-x-[19px]' : 'translate-x-[3px]',
            )}
          />
        </button>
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
            <span>
              查看已自动识别网段（Docker {detectedDocker.length} 段 · Cloudflare 内置{' '}
              {detectedCF.length} 段）
            </span>
          </button>

          {showDetectedProxies && (
            <div className="flex flex-col gap-2 rounded-[7px] border border-border bg-card px-3 py-2.5 text-[12px]">
              <div className="flex flex-col gap-1">
                <span className="font-medium text-foreground-secondary">
                  Docker / 本地私有网卡子网
                </span>
                {detectedDocker.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {detectedDocker.map((d) => (
                      <span
                        key={d.cidr}
                        className="tabular-mono rounded-[5px] border border-border bg-muted px-2 py-0.5 text-[11.5px] text-foreground"
                      >
                        {d.cidr}
                      </span>
                    ))}
                  </div>
                ) : (
                  <span className="text-[11.5px] text-muted-foreground">
                    未检测到非回环私有网卡子网
                  </span>
                )}
              </div>

              <div className="flex flex-col gap-1 border-t border-border/60 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCfCidrs((v) => !v)}
                  className="inline-flex w-fit cursor-pointer items-center gap-1 font-medium text-foreground-secondary hover:text-foreground"
                >
                  {showCfCidrs ? (
                    <ChevronDown className="size-3.5" />
                  ) : (
                    <ChevronRight className="size-3.5" />
                  )}
                  <span>Cloudflare 官方回源网段（内置 {detectedCF.length} 段）</span>
                </button>
                {showCfCidrs && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {detectedCF.map((d) => (
                      <span
                        key={d.cidr}
                        className="tabular-mono rounded-[5px] border border-border bg-muted px-2 py-0.5 text-[11px] text-muted-foreground"
                      >
                        {d.cidr}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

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
