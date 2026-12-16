import { AlertTriangle } from 'lucide-react'
import { CopyButton } from '@/components/ui/copy-button'
import {
  SNELL_NFT_AUTO_RECOVER_MIN_VERSION,
  SNELL_NFT_INSTALL_COMMANDS,
  SNELL_NFT_MISSING_TITLE,
  SNELL_NFT_RESTART_COMMANDS,
  supportsSnellNftAutoRecover,
} from '@/lib/snellNftAlert'

export function SnellNftMissingBanner({
  visible,
  agentVersion,
}: {
  visible: boolean
  agentVersion?: string
}) {
  if (!visible) return null

  const autoRecover = supportsSnellNftAutoRecover(agentVersion)

  return (
    <div
      role="alert"
      data-banner="snell-nft-missing"
      className="rounded-[10px] border border-destructive-border bg-destructive-soft px-4 py-3 text-[13px]"
    >
      <div className="flex items-start gap-2.5">
        <AlertTriangle className="mt-0.5 size-4 shrink-0 text-destructive" />
        <div className="min-w-0 flex-1">
          <div className="font-semibold text-destructive">{SNELL_NFT_MISSING_TITLE}</div>
          <p className="mt-1 mb-0 text-[12.5px] leading-relaxed text-foreground-secondary">
            当前服务器未检测到 <code className="rounded bg-muted px-1 py-0.5 text-[11.5px]">nft</code>{' '}
            命令，Snell 流量不会计入用户，且逐用户限速、连接数限制和来源 IP 屏蔽均不生效。
            {autoRecover ? (
              <>
                在该服务器安装 <code className="rounded bg-muted px-1 py-0.5 text-[11.5px]">nftables</code>{' '}
                后无需重启或重新下发配置，Agent 将自动恢复 Snell 流量计量、限速与审计（如已启用来源 IP 屏蔽、名单拦截或端口防护，可在安装后重启 Agent 或重新下发配置使其生效；仅安装命令行工具，无需启用系统防火墙服务）：
              </>
            ) : (
              <>
                当前服务器 Agent 版本（{agentVersion?.trim() || '未知'}，低于 {SNELL_NFT_AUTO_RECOVER_MIN_VERSION}）不支持自动恢复，安装{' '}
                <code className="rounded bg-muted px-1 py-0.5 text-[11.5px]">nftables</code>{' '}
                后<strong>需重启 Agent</strong>（或重新下发配置）才会恢复生效（仅安装命令行工具，无需启用系统防火墙服务）：
              </>
            )}
          </p>
          <div className="mt-2.5 grid grid-cols-1 gap-1.5 md:grid-cols-2">
            {SNELL_NFT_INSTALL_COMMANDS.map((item) => (
              <div
                key={item.distro}
                className="flex items-center justify-between gap-2 rounded-[6px] border border-border bg-card px-2.5 py-1.5"
              >
                <div className="min-w-0">
                  <div className="text-[11px] font-medium text-muted-foreground">{item.distro}</div>
                  <code className="tabular-mono block truncate text-[12px] text-foreground">
                    {item.cmd}
                  </code>
                </div>
                <CopyButton value={item.cmd} label="复制" />
              </div>
            ))}
          </div>

          {!autoRecover && (
            <div className="mt-2.5">
              <div className="mb-1 text-[11.5px] font-medium text-foreground-secondary">
                安装完成后请重启 Agent：
              </div>
              <div className="grid grid-cols-1 gap-1.5 md:grid-cols-3">
                {SNELL_NFT_RESTART_COMMANDS.map((item) => (
                  <div
                    key={item.init}
                    className="flex items-center justify-between gap-2 rounded-[6px] border border-border bg-card px-2.5 py-1.5"
                  >
                    <div className="min-w-0">
                      <div className="text-[11px] font-medium text-muted-foreground">{item.init}</div>
                      <code className="tabular-mono block truncate text-[12px] text-foreground">
                        {item.cmd}
                      </code>
                    </div>
                    <CopyButton value={item.cmd} label="复制" />
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
