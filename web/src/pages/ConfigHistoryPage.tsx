import { ConfigHistoryPanel } from '@/components/history/ConfigHistoryPanel'

export function ConfigHistoryPage() {
  return (
    <div className="flex flex-col gap-5">
      <div>
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">变更历史</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">
          查看入站、转发、出站、分流规则、套餐、服务器与系统设置的变更快照，支持字段级差异对比与安全回滚
        </p>
      </div>
      <ConfigHistoryPanel />
    </div>
  )
}
