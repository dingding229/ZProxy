export const NODE_ONLINE_POLL_INTERVAL_MS = 3_000
export const NODE_ONLINE_AUTO_CLOSE_DELAY_MS = 2_000

export interface WatchedNodeRef {
  id: number
  name: string
}

export interface NodeOnlineWaitState {
  open: boolean
  node: WatchedNodeRef | null
  online: boolean
}

export interface NodeOnlineWaitCallbacks {
  onOnlineDetected?: (node: WatchedNodeRef) => void
  onAutoClose: (node: WatchedNodeRef) => void
}

export interface TimerScheduler<T = ReturnType<typeof setTimeout>> {
  setTimeout: (fn: () => void, ms: number) => T
  clearTimeout: (id: T) => void
}

export interface NodeOnlineWaitController {
  sync: (state: NodeOnlineWaitState) => void
  cancel: () => void
  reset: () => void
  hasPendingTimer: () => boolean
}

const defaultScheduler: TimerScheduler = {
  setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimeout: (id) => globalThis.clearTimeout(id),
}

/**
 * Pure state machine controlling the one-shot auto-close behavior after a newly
 * created node comes online while its credential dialog is open.
 */
export function createNodeOnlineWaitController<T = ReturnType<typeof setTimeout>>(
  callbacks: NodeOnlineWaitCallbacks,
  options?: {
    delayMs?: number
    scheduler?: TimerScheduler<T>
  },
): NodeOnlineWaitController {
  const delayMs = options?.delayMs ?? NODE_ONLINE_AUTO_CLOSE_DELAY_MS
  const scheduler = (options?.scheduler ?? defaultScheduler) as TimerScheduler<T>

  let activeNodeId: number | null = null
  let triggeredNodeId: number | null = null
  let timerId: T | null = null

  const clearTimer = () => {
    if (timerId !== null) {
      scheduler.clearTimeout(timerId)
      timerId = null
    }
  }

  const reset = () => {
    clearTimer()
    activeNodeId = null
    triggeredNodeId = null
  }

  const cancel = () => {
    clearTimer()
    // Mark current node as already handled so subsequent syncs before close/reset
    // cannot re-arm a timer after manual cancellation.
    if (activeNodeId !== null) {
      triggeredNodeId = activeNodeId
    }
  }

  const sync = (state: NodeOnlineWaitState) => {
    if (!state.open || !state.node || state.node.id <= 0) {
      reset()
      return
    }

    if (activeNodeId !== state.node.id) {
      // Switched to a different node: discard any stale timer/state from the previous one.
      clearTimer()
      activeNodeId = state.node.id
      triggeredNodeId = null
    }

    if (!state.online) {
      return
    }

    if (triggeredNodeId === state.node.id) {
      return
    }

    triggeredNodeId = state.node.id
    const targetNode: WatchedNodeRef = { id: state.node.id, name: state.node.name }
    callbacks.onOnlineDetected?.(targetNode)
    timerId = scheduler.setTimeout(() => {
      timerId = null
      callbacks.onAutoClose(targetNode)
    }, delayMs)
  }

  return {
    sync,
    cancel,
    reset,
    hasPendingTimer: () => timerId !== null,
  }
}
