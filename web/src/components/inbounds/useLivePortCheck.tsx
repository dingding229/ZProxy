import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { AlertTriangle, CheckCircle2, Loader2, XCircle } from 'lucide-react'
import { checkNodePort } from '@/api/inbounds'
import type { RandomPortNetwork } from '@/lib/inboundOrder'

export type LivePortCheckStatus = 'idle' | 'checking' | 'available' | 'occupied' | 'unverified'

export interface LivePortCheckState {
  status: LivePortCheckStatus
  message: string
  triggerNow: () => void
}

// eslint-disable-next-line react-refresh/only-export-components
export function useLivePortCheck(opts: {
  enabled: boolean
  nodeId: number
  network: RandomPortNetwork
  listen?: string
  port: number
  endPort?: number
  excludeInboundId?: number
  excludeForwardId?: number
}): LivePortCheckState {
  const {
    enabled,
    nodeId,
    network,
    listen = '',
    port,
    endPort,
    excludeInboundId,
    excludeForwardId,
  } = opts
  const [status, setStatus] = useState<LivePortCheckStatus>('idle')
  const [message, setMessage] = useState('')
  const abortRef = useRef<AbortController | null>(null)
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const seqRef = useRef(0)

  const valid =
    enabled &&
    nodeId > 0 &&
    Number.isInteger(port) &&
    port >= 1 &&
    port <= 65535 &&
    (!endPort || (Number.isInteger(endPort) && endPort >= port && endPort <= 65535 && endPort - port + 1 <= 1000))

  const runCheck = useCallback(() => {
    if (!valid) {
      setStatus('idle')
      setMessage('')
      return
    }
    abortRef.current?.abort()
    const ctrl = new AbortController()
    abortRef.current = ctrl
    const seq = ++seqRef.current
    setStatus('checking')
    setMessage('')
    void checkNodePort(
      nodeId,
      {
        network,
        listen,
        port,
        end_port: endPort,
        exclude_inbound_id: excludeInboundId,
        exclude_forward_id: excludeForwardId,
      },
      ctrl.signal,
    )
      .then((res) => {
        if (seq !== seqRef.current) return
        if (!res.available) {
          setStatus('occupied')
          setMessage(res.message || '该端口已被占用')
        } else if (res.checked === 'none') {
          setStatus('unverified')
          setMessage(res.warning || res.message || '未能确认（服务器离线或超时）')
        } else {
          setStatus('available')
          setMessage(res.checked === 'scan' ? '可用（扫描确认）' : '可用')
        }
      })
      .catch(() => {
        if (seq !== seqRef.current) return
        if (ctrl.signal.aborted) return
        setStatus('unverified')
        setMessage('未能确认（检查请求失败）')
      })
  }, [valid, nodeId, network, listen, port, endPort, excludeInboundId, excludeForwardId])

  useEffect(() => {
    if (timerRef.current) {
      clearTimeout(timerRef.current)
      timerRef.current = null
    }
    if (!valid) {
      abortRef.current?.abort()
      setStatus('idle')
      setMessage('')
      return
    }
    timerRef.current = setTimeout(() => {
      runCheck()
    }, 500)
    return () => {
      if (timerRef.current) {
        clearTimeout(timerRef.current)
        timerRef.current = null
      }
      abortRef.current?.abort()
    }
  }, [valid, runCheck])

  const triggerNow = useCallback(() => {
    if (timerRef.current) {
      clearTimeout(timerRef.current)
      timerRef.current = null
    }
    runCheck()
  }, [runCheck])

  return { status, message, triggerNow }
}

/** 标题行右侧的短状态，固定单行，不挤压字段标题；完整原因由 PortCheckMessage 展示。 */
export function PortCheckStatusHint({ state }: { state: LivePortCheckState }) {
  if (state.status === 'idle') return null
  const base = 'inline-flex shrink-0 items-center gap-1 whitespace-nowrap text-[11.5px] leading-none'
  if (state.status === 'checking') {
    return (
      <span className={`${base} text-muted-foreground`}>
        <Loader2 className="size-3 animate-spin" />
        检查中…
      </span>
    )
  }
  if (state.status === 'available') {
    return (
      <span data-port-check="available" title={state.message} className={`${base} text-success`}>
        <CheckCircle2 className="size-3 shrink-0" />
        可用
      </span>
    )
  }
  if (state.status === 'occupied') {
    return (
      <span
        data-port-check="occupied"
        title={state.message}
        className={`${base} font-medium text-destructive`}
      >
        <XCircle className="size-3 shrink-0" />
        不可用
      </span>
    )
  }
  return (
    <span data-port-check="unverified" title={state.message} className={`${base} text-warning`}>
      <AlertTriangle className="size-3 shrink-0" />
      未能确认
    </span>
  )
}

/**
 * 输入框下方的说明位：不可用 / 未能确认时显示原因，否则显示 children（字段说明）。
 * 预留一行高度（17px），原因较长时最多显示两行，避免空状态留下多余空白。
 */
export function PortCheckMessage({
  state,
  children,
}: {
  state: LivePortCheckState
  children?: ReactNode
}) {
  const bad = state.status === 'occupied'
  const show = (bad || state.status === 'unverified') && state.message !== ''
  return (
    <div className="min-h-[17px] text-[11px] leading-[17px] text-muted-foreground">
      {show ? (
        <p
          data-port-check-message
          role="status"
          title={state.message}
          className={`line-clamp-2 break-words ${bad ? 'text-destructive' : 'text-warning'}`}
        >
          {state.message}
        </p>
      ) : (
        children
      )}
    </div>
  )
}
