import type { ReactNode } from 'react'

/**
 * 详情页统一头部组件（UIPOLISH1 §7.3）：
 * 左侧：名称 + 状态徽标 + 一行摘要；
 * 右侧：图标+文字的 outline 次操作按钮，destructive-outline 删除放最后。
 */
export function DetailPageHeader({
  title,
  badges,
  summary,
  actions,
}: {
  title: ReactNode
  badges?: ReactNode
  summary?: ReactNode
  actions?: ReactNode
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div className="min-w-0">
        <h1 className="m-0 flex flex-wrap items-center gap-2 text-[22px] font-bold tracking-[-0.025em] text-foreground">
          {title}
          {badges}
        </h1>
        {summary && (
          <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] text-muted-foreground">
            {summary}
          </div>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}
