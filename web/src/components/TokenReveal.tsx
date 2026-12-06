import { AlertTriangle } from 'lucide-react'
import { CopyButton } from '@/components/ui/copy-button'

export function TokenReveal({
  token,
  installCommand,
}: {
  token: string
  installCommand: string
}) {
  return (
    <div className="flex flex-col gap-3.5">
      <div className="flex items-start gap-2.5 rounded-[6px] border border-warning-border bg-warning-soft px-3.5 py-3 text-[13px] font-medium text-warning">
        <AlertTriangle className="mt-0.5 size-[18px] shrink-0" />
        <div>
          <strong>只显示这一次！</strong>
          数据库仅保存令牌哈希，关闭本窗口后无法再次查看，请立即复制保存或执行安装命令。
        </div>
      </div>

      <div className="flex flex-col gap-1.5">
        <span className="text-[12px] font-semibold text-foreground-secondary">节点令牌</span>
        <div className="tabular-mono flex items-center justify-between gap-2.5 rounded-[6px] border border-border bg-muted px-3 py-2.5 text-[12px] break-all">
          <span>{token}</span>
          <CopyButton value={token} label="节点令牌" className="shrink-0" />
        </div>
      </div>

      <div className="flex flex-col gap-1.5">
        <span className="text-[12px] font-semibold text-foreground-secondary">一键安装命令</span>
        <div className="tabular-mono flex items-center justify-between gap-2.5 rounded-[6px] border border-border bg-muted px-3 py-2.5 text-[12px] break-all">
          <span>{installCommand}</span>
          <CopyButton value={installCommand} label="安装命令" className="shrink-0" />
        </div>
      </div>
    </div>
  )
}
