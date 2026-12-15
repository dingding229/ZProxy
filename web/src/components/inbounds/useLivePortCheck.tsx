import { useCallback, useEffect, useRef, useState } from 'react'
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
          setMessage(res.warning || res.message || '未能确认（节点离线或超时）')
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

export function PortCheckStatusHint({ state }: { state: LivePortCheckState }) {
  if (state.status === 'idle') return null
  if (state.status === 'checking') {
    return (
      <span className="inline-flex items-center gap-1 text-[11.5px] text-muted-foreground">
        <Loader2 className="size-3 animate-spin" />
        正在检查端口…
      </span>
    )
  }
  if (state.status === 'available') {
    return (
      <span
        data-port-check="available"
        className="inline-flex items-center gap-1 text-[11.5px] text-success"
      >
        <CheckCircle2 className="size-3 shrink-0" />
        {state.message || '可用'}
      </span>
    )
  }
  if (state.status === 'occupied') {
    return (
      <span
        data-port-check="occupied"
        className="inline-flex items-center gap-1 text-[11.5px] font-medium text-destructive"
      >
        <XCircle className="size-3 shrink-0" />
        {state.message}
      </span>
    )
  }
  return (
    <span
      data-port-check="unverified"
      className="inline-flex items-center gap-1 text-[11.5px] text-warning"
    >
      <AlertTriangle className="size-3 shrink-0" />
      {state.message || '未能确认'}
    </span>
  )
}
