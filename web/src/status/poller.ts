// L04: 状态页轮询控制器——每轮使用带超时的 AbortController，
// 取消/超时/失败均释放 inflight，确保手动重试与重新显示标签页可恢复。

/** W-08: 失败退避单调递增，避免 poll_interval_sec > 15 时第 2 次失败反向缩短轮询间隔。 */
export function computeNextPollMs(basePollMs: number, failures: number): number {
  const backoff = [basePollMs, Math.max(10_000, basePollMs * 2), Math.max(30_000, basePollMs * 4)]
  const idx = Math.min(Math.max(0, failures), backoff.length - 1)
  return backoff[idx]
}

export interface StatusPollerOptions<T> {
  fetchOnce: (signal: AbortSignal) => Promise<T>
  onSuccess: (data: T) => void
  onError: (err: unknown) => void
  getNextDelayMs: (consecutiveFailures: number) => number
  isHidden: () => boolean
  timeoutMs?: number
}

export class StatusPoller<T> {
  private readonly opts: StatusPollerOptions<T>
  private readonly timeoutMs: number
  private timerId: ReturnType<typeof setTimeout> | null = null
  private activeController: AbortController | null = null
  private inflight = false
  private fatalStopped = false
  private pollSeq = 0
  private consecutiveFailures = 0

  constructor(opts: StatusPollerOptions<T>) {
    this.opts = opts
    this.timeoutMs = opts.timeoutMs ?? 10_000
  }

  get isInflight(): boolean {
    return this.inflight
  }

  get failures(): number {
    return this.consecutiveFailures
  }

  recordExternalFailure(): void {
    if (this.fatalStopped) return
    this.consecutiveFailures = Math.min(this.consecutiveFailures + 1, 2)
  }

  stop(fatal = false): void {
    if (fatal) {
      this.fatalStopped = true
    }
    this.clearTimer()
    this.abortInflight()
  }

  private clearTimer(): void {
    if (this.timerId !== null) {
      clearTimeout(this.timerId)
      this.timerId = null
    }
  }

  private abortInflight(): void {
    this.pollSeq++
    if (this.activeController) {
      const ctrl = this.activeController
      this.activeController = null
      ctrl.abort()
    }
    this.inflight = false
  }

  private scheduleNext(): void {
    this.clearTimer()
    if (this.fatalStopped || this.opts.isHidden()) return
    const delay = this.opts.getNextDelayMs(this.consecutiveFailures)
    this.timerId = setTimeout(() => {
      void this.pollOnce(false)
    }, delay)
  }

  async pollOnce(force = false): Promise<void> {
    if (this.fatalStopped) return
    if (this.inflight) {
      if (!force) return
      // 强制重试或标签页重新可见时，中止挂起的旧请求并释放 inflight
      this.abortInflight()
    }

    this.clearTimer()
    const seq = ++this.pollSeq
    const controller = new AbortController()
    this.activeController = controller
    this.inflight = true

    const abortTimer = setTimeout(() => {
      controller.abort()
    }, this.timeoutMs)

    try {
      const data = await this.opts.fetchOnce(controller.signal)
      if (seq !== this.pollSeq || this.fatalStopped) return
      this.consecutiveFailures = 0
      this.opts.onSuccess(data)
    } catch (err) {
      if (seq !== this.pollSeq || this.fatalStopped) return
      this.consecutiveFailures = Math.min(this.consecutiveFailures + 1, 2)
      this.opts.onError(err)
    } finally {
      clearTimeout(abortTimer)
      if (seq === this.pollSeq) {
        this.activeController = null
        this.inflight = false
        this.scheduleNext()
      }
    }
  }

  manualRetry(): void {
    if (this.fatalStopped) return
    this.consecutiveFailures = 0
    this.clearTimer()
    void this.pollOnce(true)
  }

  handleVisibilityChange(): void {
    if (this.opts.isHidden() || this.fatalStopped) {
      this.stop(false)
    } else {
      void this.pollOnce(true)
    }
  }
}
