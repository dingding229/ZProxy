import { useState } from 'react'
import { AlertTriangle, Check, Copy } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'

interface TokenRevealProps {
  token: string
  installCommand: string
  onDone: () => void
}

async function copyText(text: string): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      // fallback below
    }
  }
  const ta = document.createElement('textarea')
  ta.value = text
  ta.style.position = 'fixed'
  ta.style.opacity = '0'
  document.body.appendChild(ta)
  ta.select()
  let ok = false
  try {
    ok = document.execCommand('copy')
  } finally {
    document.body.removeChild(ta)
  }
  return ok
}

export function TokenReveal({ token, installCommand, onDone }: TokenRevealProps) {
  const [copiedField, setCopiedField] = useState<'token' | 'cmd' | null>(null)

  const handleCopy = async (field: 'token' | 'cmd', value: string) => {
    const ok = await copyText(value)
    if (ok) {
      setCopiedField(field)
      toast.success(field === 'token' ? '节点令牌已复制' : '安装命令已复制')
      setTimeout(() => setCopiedField((prev) => (prev === field ? null : prev)), 2000)
    } else {
      toast.error('复制失败，请手动选择复制')
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-sm text-amber-800 dark:text-amber-300">
        <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
        <p>
          <strong>令牌只显示这一次</strong>，关闭对话框后无法再次查看。请立即保存或在目标服务器上运行下方安装命令。
        </p>
      </div>

      <div className="space-y-1.5">
        <Label>节点令牌</Label>
        <div className="flex items-center gap-2">
          <code className="flex-1 break-all rounded-md border bg-muted px-3 py-2 font-mono text-xs">
            {token}
          </code>
          <Button
            variant="outline"
            size="sm"
            onClick={() => void handleCopy('token', token)}
            aria-label="复制节点令牌"
          >
            {copiedField === 'token' ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
            复制
          </Button>
        </div>
      </div>

      <div className="space-y-1.5">
        <Label>Agent 安装命令</Label>
        <div className="space-y-2">
          <pre className="whitespace-pre-wrap break-all rounded-md border bg-muted p-3 font-mono text-xs">
            {installCommand}
          </pre>
          <Button
            variant="outline"
            size="sm"
            onClick={() => void handleCopy('cmd', installCommand)}
            aria-label="复制安装命令"
          >
            {copiedField === 'cmd' ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
            复制安装命令
          </Button>
        </div>
      </div>

      <div className="flex justify-end pt-2">
        <Button onClick={onDone}>我已保存，关闭</Button>
      </div>
    </div>
  )
}
