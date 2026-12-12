import { useState } from 'react'
import type { UseFormReturn } from 'react-hook-form'
import { AlertTriangle, ChevronDown, ChevronRight } from 'lucide-react'
import type { SessionItem } from '@/api/sessions'
import type { SettingsDTO } from '@/api/settings'
import { isPrivateOrLoopbackIP } from '@/lib/nodeAddress'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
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
  const trustedProxiesCFVal = settingsForm.watch('trusted_proxies_cloudflare')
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

      <div className="flex flex-col gap-2 border-t border-border/70 pt-2.5">
        <div className="flex items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="text-[13px] font-semibold text-foreground">
              信任 Cloudflare 回源
            </div>
            <div className="text-[12px] text-muted-foreground">
              开启后信任 Cloudflare 官方回源网段（内置 {detectedCF.length} 段）的 X-Forwarded-For，默认关闭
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

        {trustedProxiesCFVal && (
          <div className="flex items-start gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-2 text-[12px] text-warning-ink">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <div>
              需在防火墙只放行 Cloudflare IP 到源站，否则任何人可借 Cloudflare 伪造来源 IP。
            </div>
          </div>
        )}

        {trustedProxiesCFVal && (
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
              <span>查看 Cloudflare 官方回源网段（内置 {detectedCF.length} 段）</span>
            </button>
            {showCfCidrs && (
              <div className="mt-1.5 flex flex-wrap gap-1.5 rounded-[8px] border border-border bg-card p-2.5">
                {detectedCF.map((d) => (
                  <span
                    key={d.cidr}
                    className="tabular-mono rounded-[6px] border border-border bg-muted px-2 py-0.5 text-[11.5px] text-muted-foreground"
                  >
                    {d.cidr}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}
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
