import { useEffect, useRef, useState } from 'react'
import { ChevronDown, Download, Loader2, ShieldAlert, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { diagnosticsDownloadURL, type DiagnosticsMode } from '@/api/systemLogs'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'

function extractDownloadFilename(cd: string | null, fallback: string): string {
  if (!cd) return fallback
  const utf8 = cd.match(/filename\*=UTF-8''([^;\s]+)/i)
  if (utf8?.[1]) {
    try {
      return decodeURIComponent(utf8[1])
    } catch {
      // ignore malformed encoding
    }
  }
  const plain = cd.match(/filename="?([^";\n]+)"?/i)
  return plain?.[1]?.trim() || fallback
}

export function DiagnosticsExportButton() {
  const [menuOpen, setMenuOpen] = useState(false)
  const [confirmFullOpen, setConfirmFullOpen] = useState(false)
  const [downloading, setDownloading] = useState(false)
  const wrapRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!menuOpen) return
    const onMouseDown = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setMenuOpen(false)
      }
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        setMenuOpen(false)
      }
    }
    document.addEventListener('mousedown', onMouseDown)
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('mousedown', onMouseDown)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [menuOpen])

  const triggerDownload = async (mode: DiagnosticsMode): Promise<boolean> => {
    if (downloading) return false
    setDownloading(true)
    try {
      const resp = await fetch(diagnosticsDownloadURL(mode), { credentials: 'include' })
      if (!resp.ok) {
        let msg = `导出诊断包失败（HTTP ${resp.status}）`
        try {
          const body = (await resp.json()) as {
            error?: { message?: string }
            message?: string
          }
          const serverMsg = body.error?.message ?? body.message
          if (serverMsg) msg = serverMsg
        } catch {
          // ignore non-JSON body
        }
        toast.error(msg)
        return false
      }

      const blob = await resp.blob()
      const filename = extractDownloadFilename(
        resp.headers.get('content-disposition'),
        `zproxy-diagnostics-${mode}.zip`,
      )
      const href = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = href
      a.download = filename
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(href)

      toast.success(mode === 'full' ? '完整诊断包已开始下载' : '脱敏诊断包已开始下载')
      return true
    } catch (err) {
      toast.error(err instanceof Error ? `导出诊断包失败：${err.message}` : '导出诊断包失败，请稍后重试')
      return false
    } finally {
      setDownloading(false)
    }
  }

  const handleSelectRedacted = () => {
    setMenuOpen(false)
    void triggerDownload('redacted')
  }

  const handleSelectFull = () => {
    setMenuOpen(false)
    setConfirmFullOpen(true)
  }

  const handleConfirmFull = async () => {
    const ok = await triggerDownload('full')
    if (ok) {
      setConfirmFullOpen(false)
    }
  }

  return (
    <div ref={wrapRef} className="relative inline-block">
      <Button
        variant="outline"
        disabled={downloading}
        aria-haspopup="menu"
        aria-expanded={menuOpen}
        onClick={() => setMenuOpen((o) => !o)}
      >
        {downloading ? (
          <Loader2 className="size-3.5 animate-spin" />
        ) : (
          <Download className="size-3.5" />
        )}
        {downloading ? '正在导出…' : '下载诊断包'}
        <ChevronDown className="size-3.5 text-muted-foreground" />
      </Button>

      {menuOpen && (
        <div
          role="menu"
          className="absolute right-0 top-[calc(100%+6px)] z-50 w-[264px] rounded-[10px] border border-border bg-popover p-1.5 shadow-[var(--shadow-popover)]"
        >
          <button
            type="button"
            role="menuitem"
            disabled={downloading}
            onClick={handleSelectRedacted}
            className="flex w-full cursor-pointer items-start gap-2.5 rounded-[7px] px-2.5 py-2 text-left transition-colors hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
          >
            <ShieldCheck className="mt-0.5 size-4 shrink-0 text-success" />
            <div className="min-w-0 flex-1">
              <div className="text-[13px] font-medium text-foreground">
                脱敏导出（推荐，隐藏 IP）
              </div>
              <div className="mt-0.5 text-[11.5px] leading-snug text-muted-foreground">
                隐藏凭据、管理路径与完整 IP，适合常规反馈
              </div>
            </div>
          </button>

          <button
            type="button"
            role="menuitem"
            disabled={downloading}
            onClick={handleSelectFull}
            className="mt-0.5 flex w-full cursor-pointer items-start gap-2.5 rounded-[7px] px-2.5 py-2 text-left transition-colors hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
          >
            <ShieldAlert className="mt-0.5 size-4 shrink-0 text-warning" />
            <div className="min-w-0 flex-1">
              <div className="text-[13px] font-medium text-foreground">
                完整导出（含 IP）
              </div>
              <div className="mt-0.5 text-[11.5px] leading-snug text-muted-foreground">
                保留完整服务器与用户 IP，仅排查网络时使用
              </div>
            </div>
          </button>
        </div>
      )}

      <ConfirmDialog
        open={confirmFullOpen}
        onOpenChange={setConfirmFullOpen}
        title="确认导出完整诊断包"
        description="完整诊断包中会包含服务器与用户的真实 IP 地址（凭据与管理路径仍会脱敏），仅建议在需要排查网络问题时导出并发送给可信的人员。确认继续导出吗？"
        confirmLabel="确认完整导出"
        cancelLabel="取消"
        destructive={false}
        loading={downloading}
        onConfirm={() => void handleConfirmFull()}
      />
    </div>
  )
}
