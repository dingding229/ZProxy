import { Download } from 'lucide-react'
import { toast } from 'sonner'
import { diagnosticsDownloadURL, useLogLevel, useSetLogLevel } from '@/api/systemLogs'
import { fmtTime } from '@/lib/format'
import { buttonVariants } from '@/components/ui/button-variants'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { SegmentedControl } from '@/components/ui/tabs'

export function SystemDiagnosticsCard() {
  const { data } = useLogLevel()
  const setLevel = useSetLogLevel()
  const current = data?.level ?? 'info'

  const handleChangeLevel = async (next: 'info' | 'debug') => {
    try {
      const res = await setLevel.mutateAsync({ level: next, duration_minutes: 30 })
      if (res.level === 'debug') {
        toast.success('已开启调试日志，30 分钟后自动恢复为信息级别')
      } else {
        toast.success('已恢复信息日志级别')
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '修改日志级别失败')
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>日志与排障</CardTitle>
        <CardDescription>
          临时开启调试日志排查疑难问题，或一键导出脱敏后的系统诊断包
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-[13.5px] font-medium text-foreground">日志级别</div>
            <div className="text-[12px] text-muted-foreground">
              {current === 'debug' && data?.expires_at
                ? `调试模式运行中，将于 ${fmtTime(data.expires_at, 'hm')} 自动恢复为信息级别`
                : '默认记录信息级别；开启调试日志将在 30 分钟后自动恢复'}
            </div>
          </div>
          <SegmentedControl<'info' | 'debug'>
            value={current}
            onChange={(v) => void handleChangeLevel(v)}
            items={[
              { value: 'info', label: '信息' },
              { value: 'debug', label: '调试 (30分)' },
            ]}
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4">
          <div>
            <div className="text-[13.5px] font-medium text-foreground">一键诊断包</div>
            <div className="text-[12px] text-muted-foreground">
              包含运行状态、协程堆栈、后台任务、最近主控日志、问题库与库表统计（已自动脱敏）
            </div>
          </div>
          <a
            href={diagnosticsDownloadURL()}
            download
            className={buttonVariants({ variant: 'outline', size: 'sm' })}
          >
            <Download className="size-3.5" />
            下载诊断包
          </a>
        </div>
      </CardContent>
    </Card>
  )
}
