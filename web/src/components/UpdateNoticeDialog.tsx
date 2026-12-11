import { ExternalLink, EyeOff, Loader2, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import {
  useCheckSystemUpdate,
  useIgnoreSystemUpdate,
  type SystemUpdateStatus,
} from '@/api/systemUpdate'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { CopyButton } from '@/components/ui/copy-button'
import { Dialog } from '@/components/ui/dialog'

const UPGRADE_CMD = 'docker compose pull && docker compose up -d'

function fmtVersionLabel(v?: string): string {
  const s = (v ?? '').trim()
  if (!s || s === 'dev') return 'dev'
  if (s.startsWith('v') || s.startsWith('edge-')) return s
  return `v${s}`
}

function safeReleaseHref(raw?: string): string {
  if (!raw) return ''
  try {
    const u = new URL(raw)
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.toString() : ''
  } catch {
    return ''
  }
}

interface UpdateNoticeDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  status: SystemUpdateStatus | undefined
}

export function UpdateNoticeDialog({ open, onOpenChange, status }: UpdateNoticeDialogProps) {
  const checkMut = useCheckSystemUpdate()
  const ignoreMut = useIgnoreSystemUpdate()

  const handleCheck = async () => {
    try {
      const res = await checkMut.mutateAsync()
      if (res.has_update) {
        toast.success(`发现新版本 v${res.latest_version}`)
      } else {
        toast.success('当前已是最新版本')
      }
    } catch (err) {
      if (err instanceof ApiError && (err.code === 'rate_limited' || err.status === 429)) {
        toast.warning('检查过于频繁，请稍后再试')
      } else {
        toast.error(err instanceof Error ? err.message : '检查更新失败')
      }
    }
  }

  const handleIgnore = async () => {
    if (!status?.latest_version) return
    try {
      await ignoreMut.mutateAsync(status.latest_version)
      toast.success(`已忽略 v${status.latest_version} 版本提示`)
      onOpenChange(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '操作失败')
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={status?.has_update ? `发现主控新版本 ${fmtVersionLabel(status.latest_version)}` : '主控版本状态'}
      description={
        status
          ? `当前版本：${fmtVersionLabel(status.current_version)}${
              status.last_checked_at > 0 ? ` · 上次检查：${fmtTime(status.last_checked_at)}` : ''
            }`
          : undefined
      }
      wide
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={checkMut.isPending}
              onClick={() => void handleCheck()}
            >
              {checkMut.isPending ? (
                <Loader2 className="size-3.5 animate-spin" />
              ) : (
                <RefreshCw className="size-3.5" />
              )}
              立即检查
            </Button>
            {status?.has_update && !status.ignored && (
              <Button
                variant="outline"
                size="sm"
                disabled={ignoreMut.isPending}
                onClick={() => void handleIgnore()}
              >
                <EyeOff className="size-3.5" />
                忽略此版本
              </Button>
            )}
          </div>
          <div className="flex items-center gap-2">
            {safeReleaseHref(status?.release_url) && (
              <a
                href={safeReleaseHref(status?.release_url)}
                target="_blank"
                rel="noreferrer"
                className="inline-flex h-8 items-center gap-1.5 rounded-[6px] border border-border px-3 text-[12px] font-medium text-foreground no-underline transition-colors hover:bg-accent"
              >
                <ExternalLink className="size-3.5" />
                查看 Release
              </a>
            )}
            <Button variant="outline" size="sm" onClick={() => onOpenChange(false)}>
              关闭
            </Button>
          </div>
        </div>
      }
    >
      <div className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2 text-[13px]">
          <Badge variant="default" className="tabular-mono">
            当前 {fmtVersionLabel(status?.current_version)}
          </Badge>
          {status?.latest_version && (
            <>
              <span className="text-muted-foreground">→</span>
              <Badge variant={status.has_update ? 'info' : 'success'} className="tabular-mono">
                最新 {fmtVersionLabel(status.latest_version)}
              </Badge>
            </>
          )}
          {status?.ignored && <Badge variant="warning">已忽略</Badge>}
        </div>

        <div className="flex flex-col gap-1.5">
          <div className="text-[12px] font-semibold text-muted-foreground">升级命令（Docker Compose）</div>
          <div className="flex items-center justify-between gap-2 rounded-[8px] border border-border bg-muted/40 px-3 py-2">
            <code className="min-w-0 flex-1 break-all tabular-mono text-[12px] text-foreground">
              {UPGRADE_CMD}
            </code>
            <CopyButton value={UPGRADE_CMD} label="升级命令" />
          </div>
        </div>

        {status?.summary ? (
          <div className="flex flex-col gap-1.5">
            <div className="text-[12px] font-semibold text-muted-foreground">更新日志摘要</div>
            <pre className="max-h-[260px] overflow-y-auto whitespace-pre-wrap break-words rounded-[8px] border border-border bg-muted/30 p-3 font-sans text-[12.5px] leading-relaxed text-foreground">
              {status.summary}
            </pre>
          </div>
        ) : (
          <div className="rounded-[8px] border border-border bg-muted/20 px-3 py-4 text-center text-[12.5px] text-muted-foreground">
            暂无更新日志摘要
          </div>
        )}
      </div>
    </Dialog>
  )
}
