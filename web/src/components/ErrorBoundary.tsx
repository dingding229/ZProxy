import { Component, type ErrorInfo, type ReactNode } from 'react'
import { AlertTriangle, Check, Copy, RefreshCw } from 'lucide-react'
import { copyText } from '@/lib/clipboard'
import { generateClientErrorId, isChunkLoadError, reportClientError } from '@/lib/errorReporter'

interface Props {
  children: ReactNode
  portal?: boolean
}

interface State {
  hasError: boolean
  errorId: string
  message: string
  stack: string
  isChunkError: boolean
  copied: boolean
  copyFailed: boolean
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = {
    hasError: false,
    errorId: '',
    message: '',
    stack: '',
    isChunkError: false,
    copied: false,
    copyFailed: false,
  }

  static getDerivedStateFromError(error: unknown): Partial<State> {
    const errId = generateClientErrorId()
    const msg = error instanceof Error ? error.message : String(error ?? '未知渲染错误')
    const stack = error instanceof Error ? error.stack ?? '' : ''
    return {
      hasError: true,
      errorId: errId,
      message: msg,
      stack,
      isChunkError: isChunkLoadError(error),
      copied: false,
      copyFailed: false,
    }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    const stack = [error.stack, info.componentStack].filter(Boolean).join('\n')
    reportClientError({
      level: 'error',
      component: this.props.portal ? 'portal.boundary' : 'web.boundary',
      message: error.message || 'React render error',
      stack,
      request_id: this.state.errorId,
      portal: this.props.portal,
    })
  }

  private handleCopy = async () => {
    const text = [
      `错误编号: ${this.state.errorId}`,
      `页面: ${window.location.href}`,
      `信息: ${this.state.message}`,
      this.state.stack ? `\n堆栈:\n${this.state.stack}` : '',
    ]
      .filter(Boolean)
      .join('\n')
    const ok = await copyText(text)
    if (ok) {
      this.setState({ copied: true, copyFailed: false })
      window.setTimeout(() => this.setState({ copied: false }), 2000)
    } else {
      this.setState({ copyFailed: true })
    }
  }

  render() {
    if (!this.state.hasError) {
      return this.props.children
    }
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-4 text-foreground">
        <div className="w-full max-w-md rounded-xl border border-border bg-card p-6 shadow-sm">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-destructive/10 text-destructive">
              <AlertTriangle className="h-5 w-5" />
            </div>
            <div className="min-w-0 flex-1">
              <h1 className="m-0 text-base font-semibold">
                {this.state.isChunkError ? '页面资源已更新' : '页面出错了'}
              </h1>
              <p className="mt-1 text-sm text-muted-foreground">
                {this.state.isChunkError
                  ? '面板可能刚完成升级，当前缓存的旧页面分包已失效，请刷新页面加载最新版本。'
                  : '页面渲染遇到异常，错误信息已自动记录。您可以刷新页面重试，或复制错误信息反馈给开发者。'}
              </p>
              <div className="mt-3 rounded-md bg-muted/60 px-3 py-2 text-xs select-all">
                <div className="font-mono text-muted-foreground">
                  错误编号：<span className="font-semibold text-foreground">{this.state.errorId}</span>
                </div>
                {this.state.message && (
                  <div className="mt-1 break-all font-mono text-[11.5px] text-muted-foreground">
                    {this.state.message}
                  </div>
                )}
              </div>
              {this.state.copyFailed && (
                <p className="mt-2 text-xs text-warning">
                  当前环境不支持自动复制，请直接选中上方错误编号与信息手动复制。
                </p>
              )}
              <div className="mt-4 flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => window.location.reload()}
                  className="inline-flex h-9 items-center gap-1.5 rounded-md bg-primary px-3.5 text-sm font-medium text-primary-foreground hover:opacity-90"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  刷新
                </button>
                <button
                  type="button"
                  onClick={() => void this.handleCopy()}
                  className="inline-flex h-9 items-center gap-1.5 rounded-md border border-border bg-background px-3.5 text-sm font-medium text-foreground hover:bg-muted"
                >
                  {this.state.copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {this.state.copied ? '已复制' : '复制错误信息'}
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    )
  }
}
