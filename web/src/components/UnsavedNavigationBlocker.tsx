import { useEffect } from 'react'
import { useBlocker } from '@tanstack/react-router'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { hasAnyUnsavedChanges, useHasUnsavedChanges } from '@/lib/useDirtyForm'

/**
 * 全局未保存修改导航守卫（UIPOLISH1 §3.2）：
 * - 拦截浏览器刷新/关闭标签页（beforeunload）；
 * - 拦截站内路由跳转与 URL 标签页切换（TanStack Router useBlocker + 站内确认弹窗）。
 */
export function UnsavedNavigationBlocker() {
  const hasDirty = useHasUnsavedChanges()

  useEffect(() => {
    if (!hasDirty) return
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (!hasAnyUnsavedChanges()) return
      e.preventDefault()
      e.returnValue = ''
    }
    window.addEventListener('beforeunload', onBeforeUnload)
    return () => window.removeEventListener('beforeunload', onBeforeUnload)
  }, [hasDirty])

  const blocker = useBlocker({
    shouldBlockFn: ({ current, next }) => {
      if (!hasAnyUnsavedChanges()) return false
      // 登出 / 401 踢回登录 / 恢复数据库后跳登录页不拦截
      if (next.pathname === '/login' || next.pathname.endsWith('/login')) {
        return false
      }
      // 同一路径且同一查询参数不拦截；切标签（search 变化）或跳转其他路由均拦截
      if (
        current.pathname === next.pathname &&
        JSON.stringify(current.search) === JSON.stringify(next.search)
      ) {
        return false
      }
      return true
    },
    withResolver: true,
    enableBeforeUnload: false,
  })

  return (
    <ConfirmDialog
      open={blocker.status === 'blocked'}
      onOpenChange={(open) => {
        if (!open && blocker.status === 'blocked') {
          blocker.reset?.()
        }
      }}
      title="放弃未保存的修改？"
      description="当前页面有未保存的更改，离开或切换标签后这些修改将丢失。"
      confirmLabel="放弃并离开"
      cancelLabel="继续编辑"
      destructive
      onConfirm={() => {
        if (blocker.status === 'blocked') {
          blocker.proceed?.()
        }
      }}
    />
  )
}
