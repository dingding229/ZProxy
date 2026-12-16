import { useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Eye,
  EyeOff,
  Info,
  Loader2,
  Settings,
} from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { CopyButton } from '@/components/ui/copy-button'
import { SegmentedControl } from '@/components/ui/tabs'
import { maskSecret } from '@/lib/format'

export type InstallOsMode = 'linux' | 'openwrt'

export interface NodeInstallCardProps {
  token?: string
  installCommand?: string
  installCommandInsecure?: string
  uninstallCommand?: string
  installCommandOpenWrt?: string
  installCommandOpenWrtInsecure?: string
  uninstallCommandOpenWrt?: string
  nodeOs?: string
  masterUrlConfigured?: boolean
  nodeOnline?: boolean
  embedded?: boolean
}

function isOpenWrtOS(os?: string): boolean {
  return Boolean(os && /openwrt/i.test(os))
}

function shellSingleQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`
}

function buildFallbackBaseOrigin(): string {
  if (typeof window === 'undefined') return 'https://panel.example.com'
  const base = new URL(document.baseURI)
  const bp = base.pathname.replace(/\/+$/, '')
  return `${base.origin}${bp}`
}

function extractScriptUrl(cmd?: string): string {
  const m = cmd?.match(/https?:\/\/[^\s'"]+\/dl\/install-agent\.sh/)
  return m ? m[0] : `${buildFallbackBaseOrigin()}/dl/install-agent.sh`
}

function deriveLinuxInsecureCommand(cmd: string): string {
  let out = cmd.replace(/\bcurl\s+-fsSL\b/, 'curl -fsSLk')
  if (!out.includes('--insecure')) {
    out = `${out} --insecure`
  }
  return out
}

function deriveLinuxUninstallCommand(cmd: string): string {
  const scriptUrl = extractScriptUrl(cmd)
  return `curl -fsSL ${shellSingleQuote(scriptUrl)} | sh -s -- uninstall --purge`
}

function deriveOpenWrtInstallCommand(linuxBaseCmd: string, token?: string): string {
  const scriptUrl = extractScriptUrl(linuxBaseCmd)
  const tok = token || '<NODE_TOKEN>'
  return `wget -O - ${shellSingleQuote(scriptUrl)} | sh -s -- --token ${shellSingleQuote(tok)}`
}

function deriveOpenWrtInsecureCommand(cmd: string): string {
  let out = cmd.includes('--no-check-certificate')
    ? cmd
    : cmd.replace(/\bwget\s+(?:-q\s+)?-O\s+-/, 'wget -O - --no-check-certificate')
  if (!out.includes('--insecure')) {
    out = `${out} --insecure`
  }
  return out
}

function deriveOpenWrtUninstallCommand(cmd: string): string {
  const scriptUrl = extractScriptUrl(cmd)
  return `wget -O - ${shellSingleQuote(scriptUrl)} | sh -s -- uninstall --purge`
}

export function NodeInstallCommandContent({
  token,
  installCommand,
  installCommandInsecure,
  uninstallCommand,
  installCommandOpenWrt,
  installCommandOpenWrtInsecure,
  uninstallCommandOpenWrt,
  nodeOs,
  masterUrlConfigured,
  nodeOnline,
}: NodeInstallCardProps) {
  const [manualOsMode, setManualOsMode] = useState<InstallOsMode | null>(null)
  const [insecure, setInsecure] = useState(false)
  const [revealToken, setRevealToken] = useState(false)

  const osMode: InstallOsMode = manualOsMode ?? (isOpenWrtOS(nodeOs) ? 'openwrt' : 'linux')
  const hasRealToken = Boolean(token)

  const linuxBaseCmd = useMemo(() => {
    if (installCommand && installCommand.trim()) return installCommand.trim()
    const tok = token || '<NODE_TOKEN>'
    const scriptUrl = `${buildFallbackBaseOrigin()}/dl/install-agent.sh`
    return `curl -fsSL ${shellSingleQuote(scriptUrl)} | sh -s -- --token ${shellSingleQuote(tok)}`
  }, [installCommand, token])

  const openWrtBaseCmd = useMemo(() => {
    if (installCommandOpenWrt && installCommandOpenWrt.trim()) return installCommandOpenWrt.trim()
    return deriveOpenWrtInstallCommand(linuxBaseCmd, token)
  }, [installCommandOpenWrt, linuxBaseCmd, token])

  const effectiveInstallCmd = useMemo(() => {
    if (osMode === 'openwrt') {
      return insecure
        ? (installCommandOpenWrtInsecure?.trim() || deriveOpenWrtInsecureCommand(openWrtBaseCmd))
        : openWrtBaseCmd
    }
    return insecure
      ? (installCommandInsecure?.trim() || deriveLinuxInsecureCommand(linuxBaseCmd))
      : linuxBaseCmd
  }, [
    osMode,
    insecure,
    linuxBaseCmd,
    installCommandInsecure,
    openWrtBaseCmd,
    installCommandOpenWrtInsecure,
  ])

  const effectiveUninstallCmd = useMemo(() => {
    if (osMode === 'openwrt') {
      return uninstallCommandOpenWrt?.trim() || deriveOpenWrtUninstallCommand(openWrtBaseCmd)
    }
    return uninstallCommand?.trim() || deriveLinuxUninstallCommand(linuxBaseCmd)
  }, [osMode, uninstallCommand, uninstallCommandOpenWrt, linuxBaseCmd, openWrtBaseCmd])

  const isPlaceholder = !hasRealToken || effectiveInstallCmd.includes('<NODE_TOKEN>')
  const displayedInstallCmd =
    token && !revealToken ? effectiveInstallCmd.split(token).join(maskSecret(token)) : effectiveInstallCmd

  return (
    <div className="flex flex-col gap-3.5">
      {masterUrlConfigured === false && (
        <div className="flex flex-wrap items-start justify-between gap-3 rounded-[8px] border border-warning-border bg-warning-soft px-3.5 py-2.5 text-[12.5px] text-warning">
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <div>
              <div className="font-semibold">主控尚未配置外部访问地址（public_url）</div>
              <div className="mt-0.5">
                未配置时 <span className="tabular-mono">/dl/install-agent.sh</span> 将返回 503，建议先在系统设置填写主控外部地址。
              </div>
            </div>
          </div>
          <Link to="/settings">
            <Button variant="outline" size="xs">
              <Settings className="size-3.5" />
              去设置页配置
            </Button>
          </Link>
        </div>
      )}

      {hasRealToken ? (
        <div className="flex items-start gap-2 rounded-[8px] border border-info-border bg-info-soft px-3.5 py-2.5 text-[12.5px] text-info">
          <Info className="mt-0.5 size-4 shrink-0" />
          <div>
            安装命令已自动填入该服务器的真实令牌，随时可在服务器详情页再次查看或复制；如需更换凭据，请点击「重置令牌」。
          </div>
        </div>
      ) : (
        <div className="flex items-start gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3.5 py-2.5 text-[12.5px] text-warning">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <div>
            当前服务器为早期创建的服务器，尚未缓存可还原令牌：<strong>Agent 下次连接后自动显示</strong>，或点击页面上方「重置令牌」立即重新生成。
          </div>
        </div>
      )}

      {typeof nodeOnline === 'boolean' && (
        <div
          className={
            nodeOnline
              ? 'flex items-center justify-between gap-2 rounded-[8px] border border-success-border bg-success-soft px-3.5 py-2 text-[12.5px] text-success'
              : 'flex items-center justify-between gap-2 rounded-[8px] border border-border bg-muted/40 px-3.5 py-2 text-[12.5px] text-muted-foreground'
          }
        >
          <span className="flex items-center gap-2">
            {nodeOnline ? (
              <>
                <CheckCircle2 className="size-4 shrink-0" />
                <span>服务器已连入上线，WebSocket 心跳正常</span>
              </>
            ) : (
              <>
                <Loader2 className="size-4 shrink-0 animate-spin" />
                <span>等待服务器执行安装命令并连入主控…</span>
              </>
            )}
          </span>
          <Badge variant={nodeOnline ? 'success' : 'default'}>
            {nodeOnline ? '已上线' : '等待连接'}
          </Badge>
        </div>
      )}

      {token && (
        <div className="flex flex-col gap-1.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[12px] font-semibold text-foreground-secondary">服务器令牌</span>
            <Button
              variant="ghost"
              size="xs"
              onClick={() => setRevealToken((v) => !v)}
            >
              {revealToken ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
              {revealToken ? '隐藏令牌' : '显示令牌'}
            </Button>
          </div>
          <div className="tabular-mono flex items-center justify-between gap-2.5 rounded-[8px] border border-border bg-muted px-3 py-2 text-[12px] break-all">
            <span>{revealToken ? token : maskSecret(token)}</span>
            <CopyButton value={token} label="服务器令牌" className="shrink-0" />
          </div>
        </div>
      )}

      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <SegmentedControl<InstallOsMode>
            value={osMode}
            onChange={setManualOsMode}
            className="max-w-full flex-wrap"
            items={[
              { value: 'linux', label: 'Linux（systemd / Alpine）' },
              { value: 'openwrt', label: 'OpenWrt' },
            ]}
          />
          <div className="flex flex-wrap items-center gap-3 text-[12px] text-muted-foreground">
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <Checkbox checked={insecure} onChange={setInsecure} ariaLabel="自签证书 (--insecure)" />
              <span>自签证书 (--insecure)</span>
            </label>
          </div>
        </div>

        <span className="text-[12px] font-semibold text-foreground-secondary">
          一键安装命令{isPlaceholder ? '（占位符模板）' : ''}
        </span>

        <div
          data-install-command-box=""
          className="tabular-mono flex items-start justify-between gap-2.5 rounded-[8px] border border-border bg-terminal-bg px-3.5 py-3 text-[12px] leading-relaxed text-terminal-fg break-all"
        >
          <span>{displayedInstallCmd}</span>
          <CopyButton
            value={effectiveInstallCmd}
            label="安装命令"
            className="shrink-0 border-white/15 bg-white/10 text-white hover:bg-white/20"
          />
        </div>
        {osMode === 'openwrt' && (
          <p className="m-0 text-[11.5px] text-muted-foreground">
            需 OpenWrt 22.03 及以上，x86_64 或 arm64；缺少的依赖会自动安装
          </p>
        )}
      </div>

      <div className="flex flex-col gap-1.5">
        <span className="text-[12px] font-semibold text-foreground-secondary">卸载命令（uninstall）</span>
        <div
          data-uninstall-command-box=""
          className="tabular-mono flex items-center justify-between gap-2.5 rounded-[8px] border border-border bg-muted px-3 py-2 text-[12px] break-all"
        >
          <span>{effectiveUninstallCmd}</span>
          <CopyButton value={effectiveUninstallCmd} label="卸载命令" className="shrink-0" />
        </div>
      </div>
    </div>
  )
}

export function NodeInstallCard(props: NodeInstallCardProps) {
  const [expanded, setExpanded] = useState(!props.nodeOnline)
  return (
    <Card>
      <CardHeader className="flex-wrap gap-3">
        <div>
          <CardTitle>Agent 安装与卸载命令</CardTitle>
          <CardDescription>
            支持 systemd（Debian / Ubuntu / Rocky）、OpenRC（Alpine）与 OpenWrt（procd），自动识别 amd64 / arm64
          </CardDescription>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => setExpanded((v) => !v)}
        >
          {expanded ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
          {expanded ? '收起' : '展开查看'}
        </Button>
      </CardHeader>
      {expanded && (
        <CardContent>
          <NodeInstallCommandContent {...props} />
        </CardContent>
      )}
    </Card>
  )
}
