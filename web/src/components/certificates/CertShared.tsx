import { useEffect, useRef, useState, type ReactNode, type TextareaHTMLAttributes } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  KeyRound,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Upload,
  XCircle,
} from 'lucide-react'
import { useCertTask } from '@/api/certificates'
import { Badge } from '@/components/ui/badge'
import { cn } from '@/lib/utils'
import { daysUntilExpiry, fmtDateOnly } from './certUtils'

export function CertTextarea({ className, ...props }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return (
    <textarea
      className={cn(
        'flex w-full rounded-[6px] border border-border-strong bg-card px-2.5 py-2 text-[13px] text-foreground transition-colors placeholder:text-muted-subtle focus:border-primary focus:outline-none focus:ring-[3px] focus:ring-primary-soft disabled:cursor-not-allowed disabled:opacity-50',
        className,
      )}
      {...props}
    />
  )
}

export function FieldHint({ children }: { children: ReactNode }) {
  return <p className="mt-1 text-[12px] text-muted-foreground">{children}</p>
}

export function FieldError({ children }: { children: ReactNode }) {
  return (
    <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12.5px] text-destructive">
      {children}
    </div>
  )
}

export function CertSourceBadge({ source }: { source: string }) {
  switch (source) {
    case 'acme':
      return (
        <Badge variant="teal">
          <RefreshCw className="size-3" />
          ACME
        </Badge>
      )
    case 'upload':
      return (
        <Badge variant="info">
          <Upload className="size-3" />
          手动上传
        </Badge>
      )
    case 'selfsigned':
      return (
        <Badge variant="default">
          <ShieldCheck className="size-3" />
          自签证书
        </Badge>
      )
    default:
      return <Badge variant="default">{source || '未知'}</Badge>
  }
}

export function CertExpiryDisplay({
  notAfter,
  compact = false,
}: {
  notAfter: number
  compact?: boolean
}) {
  const days = daysUntilExpiry(notAfter)
  const dateStr = fmtDateOnly(notAfter)

  let variant: 'destructive' | 'warning' | 'success' = 'success'
  let label = `剩余 ${days} 天`
  if (days <= 0) {
    variant = 'destructive'
    label = '已过期'
  } else if (days <= 14) {
    variant = 'destructive'
    label = `剩余 ${days} 天`
  } else if (days <= 30) {
    variant = 'warning'
    label = `剩余 ${days} 天`
  }

  return (
    <div className={cn('flex items-center gap-2', compact ? 'flex-wrap' : 'flex-col items-start gap-0.5')}>
      <Badge variant={variant} className="tabular-mono">
        <Clock className="size-3" />
        {label}
      </Badge>
      <span className="tabular-mono text-[11px] text-muted-foreground">{dateStr}</span>
    </div>
  )
}

export function CertAlertBadges({
  expiringSoon,
  needsReentry,
}: {
  expiringSoon: boolean
  needsReentry: boolean
}) {
  if (!expiringSoon && !needsReentry) return null
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {needsReentry && (
        <Badge variant="destructive" title="主控密钥已变化，需重新录入私钥或重新签发">
          <KeyRound className="size-3" />
          需重录私钥
        </Badge>
      )}
      {expiringSoon && (
        <Badge variant="warning" title="证书即将过期，建议尽快续期或替换">
          <AlertTriangle className="size-3" />
          即将过期
        </Badge>
      )}
    </div>
  )
}

export function CertDomainsCell({ domains }: { domains: string[] }) {
  const [expanded, setExpanded] = useState(false)
  const validDomains = (domains ?? []).map((d) => d.trim()).filter(Boolean)

  if (validDomains.length === 0) {
    return <span className="text-[12px] text-muted-subtle">—</span>
  }
  const primary = validDomains[0]
  const rest = validDomains.slice(1)
  const allTitle = validDomains.join(', ')

  return (
    <div className="flex min-w-0 flex-col gap-1">
      <div className="flex min-w-0 items-center gap-1.5" title={allTitle}>
        <span
          className="font-mono tabular-mono min-w-0 flex-1 truncate text-[12.5px] font-medium text-foreground"
          title={allTitle}
        >
          {primary}
        </span>
        {rest.length > 0 && (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation()
              setExpanded((v) => !v)
            }}
            className="tabular-mono inline-flex shrink-0 items-center gap-0.5 rounded-full border border-border bg-muted px-1.5 py-0.5 text-[11px] font-medium text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground cursor-pointer"
            title={expanded ? '收起其余域名' : `展开其余 ${rest.length} 个域名（${rest.join(', ')}）`}
          >
            +{rest.length}
            {expanded ? <ChevronUp className="size-3" /> : <ChevronDown className="size-3" />}
          </button>
        )}
      </div>
      {expanded && rest.length > 0 && (
        <div className="flex flex-wrap gap-1 pt-0.5">
          {rest.map((d) => (
            <span
              key={d}
              className="font-mono tabular-mono rounded-[4px] border border-border bg-muted px-1.5 py-0.5 text-[11px] text-foreground-secondary"
            >
              {d}
            </span>
          ))}
        </div>
      )}
    </div>
  )
}

export function CertTaskProgressPanel({
  taskId,
  title,
  onSucceeded,
  onFailed,
}: {
  taskId: string
  title: string
  onSucceeded?: (certId: number) => void
  onFailed?: (error: string) => void
}) {
  const taskQ = useCertTask(taskId)
  const task = taskQ.data
  const handledRef = useRef<string | null>(null)
  const logEndRef = useRef<HTMLDivElement>(null)

  const status = task?.status ?? 'pending'
  const logs = task?.logs ?? []

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' })
  }, [logs.length])

  useEffect(() => {
    if (!task) return
    const key = `${task.id}:${task.status}`
    if (handledRef.current === key) return
    if (task.status === 'succeeded') {
      handledRef.current = key
      onSucceeded?.(task.cert_id)
    } else if (task.status === 'failed') {
      handledRef.current = key
      onFailed?.(task.error || '任务执行失败')
    }
  }, [task, onSucceeded, onFailed])

  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center justify-between gap-2 rounded-[8px] border border-border bg-muted/60 px-3.5 py-2.5">
        <div className="flex min-w-0 items-center gap-2.5">
          {status === 'succeeded' ? (
            <CheckCircle2 className="size-4 shrink-0 text-success" />
          ) : status === 'failed' ? (
            <XCircle className="size-4 shrink-0 text-destructive" />
          ) : (
            <Loader2 className="size-4 shrink-0 animate-spin text-primary-ink" />
          )}
          <div className="min-w-0">
            <div className="truncate text-[13px] font-semibold text-foreground">{title}</div>
            <div className="tabular-mono text-[11px] text-muted-foreground">任务 ID: {taskId}</div>
          </div>
        </div>
        <Badge
          variant={
            status === 'succeeded'
              ? 'success'
              : status === 'failed'
                ? 'destructive'
                : status === 'running'
                  ? 'teal'
                  : 'default'
          }
        >
          {status === 'succeeded'
            ? '已完成'
            : status === 'failed'
              ? '失败'
              : status === 'running'
                ? '执行中'
                : '排队中'}
        </Badge>
      </div>

      <div className="max-h-[260px] overflow-y-auto rounded-[8px] border border-border bg-terminal-bg p-3 font-mono text-[12px] leading-relaxed text-terminal-fg">
        {logs.length === 0 ? (
          <div className="text-slate-400">正在初始化任务并等待步骤日志…</div>
        ) : (
          <div className="flex flex-col gap-1">
            {logs.map((line, idx) => (
              <div key={`${idx}-${line.slice(0, 24)}`} className="flex gap-2.5 break-all">
                <span className="tabular-mono w-5 shrink-0 select-none text-right text-slate-500">
                  {idx + 1}
                </span>
                <span>{line}</span>
              </div>
            ))}
          </div>
        )}
        <div ref={logEndRef} />
      </div>

      {status === 'failed' && task?.error && (
        <div className="rounded-[8px] border border-destructive-border bg-destructive-soft px-3.5 py-2.5 text-[12.5px] text-destructive">
          <div className="font-semibold">执行失败</div>
          <div className="mt-0.5 break-all">{task.error}</div>
        </div>
      )}

      {taskQ.isError && (
        <div className="rounded-[8px] border border-warning-border bg-warning-soft px-3.5 py-2 text-[12px] text-warning">
          轮询任务状态时出错：{taskQ.error instanceof Error ? taskQ.error.message : '网络异常'}
        </div>
      )}
    </div>
  )
}
