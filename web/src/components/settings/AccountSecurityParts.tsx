import { AlertTriangle, Copy, Download } from 'lucide-react'
import { toast } from 'sonner'
import type { LoginHistoryItem } from '@/api/auth'
import { copyText } from '@/lib/clipboard'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { IpWithGeo } from '@/components/IpWithGeo'

function simplifyUserAgent(ua: string): string {
  const s = ua.trim()
  if (!s) return '未知设备'
  if (/curl\//i.test(s)) return 'curl'
  if (/go-http-client/i.test(s)) return 'Go HTTP Client'

  let os = ''
  if (/iphone|ipad|ipod/i.test(s)) os = 'iOS'
  else if (/android/i.test(s)) os = 'Android'
  else if (/mac os x|macintosh/i.test(s)) os = 'macOS'
  else if (/windows/i.test(s)) os = 'Windows'
  else if (/linux/i.test(s)) os = 'Linux'

  let browser = ''
  if (/edg\//i.test(s)) browser = 'Edge'
  else if (/chrome\//i.test(s) && !/chromium/i.test(s)) browser = 'Chrome'
  else if (/firefox\//i.test(s)) browser = 'Firefox'
  else if (/safari\//i.test(s) && !/chrome/i.test(s)) browser = 'Safari'

  if (os && browser) return `${os} · ${browser}`
  if (os || browser) return os || browser
  return s.length > 36 ? `${s.slice(0, 36)}…` : s
}

function formatHistoryReason(item: LoginHistoryItem): string {
  const r = item.reason
  if (item.action === 'auth.totp_enable') return '启用两步验证'
  if (item.action === 'auth.totp_disable') return '关闭两步验证'
  if (item.action === 'auth.totp_recovery_regenerate') return '重新生成恢复码'
  if (item.action === 'auth.password_change') return '修改管理员密码'

  switch (r) {
    case 'invalid_credentials':
      return '账号或密码错误'
    case 'invalid_totp':
      return '两步验证码或恢复码错误'
    case 'rate_limited':
      return '触发登录频率限制'
    case 'account_locked':
      return '账号临时锁定'
    case 'totp':
      return '动态验证码登录'
    case 'recovery_code':
      return item.recovery_codes_left !== undefined
        ? `恢复码登录（剩余 ${item.recovery_codes_left} 个）`
        : '恢复码登录'
    case '':
      return item.result === 'success' ? '密码登录' : '登录失败'
    default:
      return r
  }
}

function downloadRecoveryCodesTxt(codes: string[], username: string) {
  const content = [
    `ZProxy 管理员两步验证恢复码（账号：${username}）`,
    `生成时间：${fmtTime(Math.floor(Date.now() / 1000), 'full')}`,
    '每个恢复码仅可使用一次，请妥善离线保存：',
    '',
    ...codes,
    '',
  ].join('\n')
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `zproxy-recovery-codes-${username}.txt`
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function RecoveryCodesPanel({
  codes,
  username,
  savedConfirmed,
  onSavedConfirmedChange,
}: {
  codes: string[]
  username: string
  savedConfirmed: boolean
  onSavedConfirmedChange: (checked: boolean) => void
}) {
  const handleCopyAll = async () => {
    const ok = await copyText(codes.join('\n'))
    if (ok) {
      toast.success('已复制全部 10 个恢复码')
    } else {
      toast.error('复制失败，请手动选中复制')
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-start gap-2.5 rounded-[8px] border border-warning/40 bg-warning-soft px-3 py-2.5 text-[12px] leading-relaxed text-foreground">
        <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
        <div>
          <strong>仅显示这一次！</strong>
          系统仅保存恢复码哈希，关闭本窗口后无法再次查看。请立即复制或下载并离线保管；当无法获取动态验证码时，每个恢复码可一次性登录使用。
        </div>
      </div>

      <div className="grid grid-cols-2 gap-2 rounded-[8px] border border-border bg-muted p-3">
        {codes.map((c) => (
          <div
            key={c}
            className="tabular-mono rounded-[6px] border border-border bg-card px-2.5 py-1.5 text-center text-[13px] font-semibold tracking-wider text-foreground"
          >
            {c}
          </div>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" variant="outline" size="sm" onClick={() => void handleCopyAll()}>
          <Copy className="size-3.5" />
          复制全部
        </Button>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => downloadRecoveryCodesTxt(codes, username)}
        >
          <Download className="size-3.5" />
          下载 .txt
        </Button>
      </div>

      <label className="flex cursor-pointer items-center gap-2 rounded-[8px] border border-border bg-muted/60 px-3 py-2.5 text-[13px] font-medium text-foreground">
        <input
          type="checkbox"
          checked={savedConfirmed}
          onChange={(e) => onSavedConfirmedChange(e.target.checked)}
          className="size-4 accent-[var(--primary)]"
        />
        <span>我已安全保存这些恢复码</span>
      </label>
    </div>
  )
}

export function LoginHistoryPanel({
  history,
  isLoading,
  isError,
  error,
  hasPrev,
  hasMore,
  onPrev,
  onNext,
  onRetry,
}: {
  history: LoginHistoryItem[]
  isLoading: boolean
  isError: boolean
  error: unknown
  hasPrev: boolean
  hasMore: boolean
  onPrev: () => void
  onNext: () => void
  onRetry: () => void
}) {
  return (
    <div>
      <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="m-0 text-[13px] font-semibold text-foreground">登录与安全记录</h3>
          <p className="m-0 text-[12px] text-muted-foreground">
            记录管理员登录成功/失败及两步验证变更事件
          </p>
        </div>
        <div className="flex items-center gap-1.5">
          <Button type="button" variant="outline" size="xs" disabled={!hasPrev} onClick={onPrev}>
            较新记录
          </Button>
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={!hasMore || history.length === 0}
            onClick={onNext}
          >
            更早记录 →
          </Button>
        </div>
      </div>

      {isLoading ? (
        <div className="flex flex-col gap-2">
          <Skeleton className="h-9 w-full" />
          <Skeleton className="h-9 w-full" />
          <Skeleton className="h-9 w-full" />
        </div>
      ) : isError ? (
        <ErrorState
          title="加载登录记录失败"
          message={error instanceof Error ? error.message : '请稍后重试'}
          onRetry={onRetry}
        />
      ) : (
        <>
          <div className="hidden overflow-hidden rounded-[8px] border border-border md:block">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>时间</TableHead>
                  <TableHead>IP 地址</TableHead>
                  <TableHead>设备</TableHead>
                  <TableHead>结果</TableHead>
                  <TableHead>说明 / 原因</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {history.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={5} className="py-8 text-center text-muted-foreground">
                      暂无登录与安全记录
                    </TableCell>
                  </TableRow>
                ) : (
                  history.map((item) => (
                    <TableRow key={item.id}>
                      <TableCell className="tabular-mono whitespace-nowrap text-muted-foreground">
                        {fmtTime(item.time, 'full')}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        <IpWithGeo ip={item.ip} />
                      </TableCell>
                      <TableCell
                        className="max-w-[200px] truncate whitespace-nowrap"
                        title={item.user_agent || undefined}
                      >
                        {simplifyUserAgent(item.user_agent)}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        {item.result === 'failed' ? (
                          <Badge variant="destructive">失败</Badge>
                        ) : (
                          <Badge variant="success">成功</Badge>
                        )}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-muted-foreground">
                        {formatHistoryReason(item)}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>

          <div className="flex flex-col gap-2 md:hidden">
            {history.length === 0 ? (
              <div className="rounded-[8px] border border-border py-6 text-center text-[13px] text-muted-foreground">
                暂无登录与安全记录
              </div>
            ) : (
              history.map((item) => (
                <div
                  key={item.id}
                  className="flex flex-col gap-1 rounded-[8px] border border-border bg-card p-3 text-[12px]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <IpWithGeo ip={item.ip} className="font-medium" />
                    {item.result === 'failed' ? (
                      <Badge variant="destructive">失败</Badge>
                    ) : (
                      <Badge variant="success">成功</Badge>
                    )}
                  </div>
                  <div className="text-foreground-secondary">{formatHistoryReason(item)}</div>
                  <div className="tabular-mono flex items-center justify-between text-[11px] text-muted-foreground">
                    <span className="truncate">{simplifyUserAgent(item.user_agent)}</span>
                    <span className="shrink-0">{fmtTime(item.time, 'full')}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </>
      )}
    </div>
  )
}
