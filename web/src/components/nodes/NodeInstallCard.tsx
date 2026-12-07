import { useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { AlertTriangle, CheckCircle2, Info, Loader2, Settings, Terminal, Trash2 } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { CopyButton } from '@/components/ui/copy-button'

export interface NodeInstallCardProps {
  token?: string
  installCommand?: string
  installCommandInsecure?: string
  uninstallCommand?: string
  masterUrlConfigured?: boolean
  nodeOnline?: boolean
  embedded?: boolean
}

function buildFallbackBaseOrigin(): string {
  if (typeof window === 'undefined') return 'https://panel.example.com'
  const base = new URL(document.baseURI)
  const bp = base.pathname.replace(/\/+$/, '')
  return `${base.origin}${bp}`
}

function deriveInsecureCommand(cmd: string): string {
  let out = cmd.replace(/\bcurl\s+-fsSL\b/, 'curl -fsSLk')
  if (!out.includes('--insecure')) {
    out = `${out} --insecure`
  }
  return out
}

function deriveUninstallCommand(cmd: string): string {
  const m = cmd.match(/https?:\/\/[^\s'"]+\/dl\/install-agent\.sh/)
  const scriptUrl = m ? m[0] : `${buildFallbackBaseOrigin()}/dl/install-agent.sh`
  return `curl -fsSL ${scriptUrl} | sh -s -- uninstall --purge`
}

export function NodeInstallCommandContent({
  token,
  installCommand,
  installCommandInsecure,
  uninstallCommand,
  masterUrlConfigured,
  nodeOnline,
}: NodeInstallCardProps) {
  const [insecure, setInsecure] = useState(false)
  const [withSnell, setWithSnell] = useState(false)
  const [showUninstall, setShowUninstall] = useState(false)

  const hasRealToken = Boolean(token)
  const baseCmd = useMemo(() => {
    if (installCommand && installCommand.trim()) return installCommand.trim()
    const tok = token || '<NODE_TOKEN>'
    return `curl -fsSL ${buildFallbackBaseOrigin()}/dl/install-agent.sh | sh -s -- --token ${tok}`
  }, [installCommand, token])

  const effectiveInstallCmd = useMemo(() => {
    let cmd = insecure
      ? (installCommandInsecure?.trim() || deriveInsecureCommand(baseCmd))
      : baseCmd
    if (withSnell && !cmd.includes('--with-snell')) {
      cmd = `${cmd} --with-snell`
    }
    return cmd
  }, [baseCmd, installCommandInsecure, insecure, withSnell])

  const effectiveUninstallCmd = useMemo(
    () => uninstallCommand?.trim() || deriveUninstallCommand(baseCmd),
    [uninstallCommand, baseCmd],
  )

  const isPlaceholder = !hasRealToken || effectiveInstallCmd.includes('<NODE_TOKEN>')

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
        <div className="flex items-start gap-2.5 rounded-[8px] border border-warning-border bg-warning-soft px-3.5 py-2.5 text-[12.5px] font-medium text-warning">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <div>
            <strong>只显示这一次！</strong>
            数据库仅保存令牌哈希，关闭本窗口后无法再次查看明文令牌，请立即复制保存或直接执行安装命令。
          </div>
        </div>
      ) : (
        <div className="flex items-start gap-2 rounded-[8px] border border-info-border bg-info-soft px-3.5 py-2.5 text-[12.5px] text-info">
          <Info className="mt-0.5 size-4 shrink-0" />
          <div>
            下方命令中的 <span className="tabular-mono font-semibold">&lt;NODE_TOKEN&gt;</span>{' '}
            为占位符（数据库仅存令牌哈希）。如需含真实令牌的完整命令，请使用创建时保存的令牌或点击页面上方「重置令牌」重新生成。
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
                <span>节点已连入上线，WebSocket 心跳正常</span>
              </>
            ) : (
              <>
                <Loader2 className="size-4 shrink-0 animate-spin" />
                <span>等待节点执行安装命令并连入主控…</span>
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
          <span className="text-[12px] font-semibold text-foreground-secondary">节点令牌</span>
          <div className="tabular-mono flex items-center justify-between gap-2.5 rounded-[7px] border border-border bg-muted px-3 py-2 text-[12px] break-all">
            <span>{token}</span>
            <CopyButton value={token} label="节点令牌" className="shrink-0" />
          </div>
        </div>
      )}

      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-[12px] font-semibold text-foreground-secondary">
            一键安装命令{isPlaceholder ? '（占位符模板）' : ''}
          </span>
          <div className="flex flex-wrap items-center gap-3 text-[12px] text-muted-foreground">
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={withSnell}
                onChange={(e) => setWithSnell(e.target.checked)}
                className="size-3.5 accent-primary"
              />
              <span>附带 Snell (--with-snell)</span>
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={insecure}
                onChange={(e) => setInsecure(e.target.checked)}
                className="size-3.5 accent-primary"
              />
              <span>自签证书 (--insecure)</span>
            </label>
          </div>
        </div>

        <div className="tabular-mono flex items-start justify-between gap-2.5 rounded-[8px] border border-border bg-[#0c1218] px-3.5 py-3 text-[12px] leading-relaxed text-[#e2e8f0] break-all">
          <span>{effectiveInstallCmd}</span>
          <CopyButton
            value={effectiveInstallCmd}
            label="安装命令"
            className="shrink-0 border-white/15 bg-white/10 text-white hover:bg-white/20"
          />
        </div>
      </div>

      <div className="flex flex-col gap-1.5">
        <button
          type="button"
          onClick={() => setShowUninstall((v) => !v)}
          className="inline-flex w-fit items-center gap-1.5 text-[12px] font-medium text-muted-foreground hover:text-foreground cursor-pointer"
        >
          <Trash2 className="size-3.5" />
          <span>{showUninstall ? '隐藏卸载命令' : '查看卸载命令（uninstall）'}</span>
        </button>
        {showUninstall && (
          <div className="tabular-mono flex items-center justify-between gap-2.5 rounded-[7px] border border-border bg-muted px-3 py-2 text-[12px] break-all">
            <span>{effectiveUninstallCmd}</span>
            <CopyButton value={effectiveUninstallCmd} label="卸载命令" className="shrink-0" />
          </div>
        )}
      </div>
    </div>
  )
}

export function NodeInstallCard(props: NodeInstallCardProps) {
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="flex items-center gap-2">
            <Terminal className="size-4" />
            <span>Agent 安装与卸载命令</span>
          </CardTitle>
          <CardDescription>
            支持 systemd（Debian / Ubuntu / Rocky）与 OpenRC（Alpine），自动识别 amd64 / arm64
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <NodeInstallCommandContent {...props} />
      </CardContent>
    </Card>
  )
}
