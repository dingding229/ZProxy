export interface IssueDisplay {
  title: string
  rawMessage: string
  isFriendly: boolean
}

const TRANSIENT_RECONNECT_PATTERNS = [
  /eof/i,
  /cloudflare\s+websocket\s+proxy\s+restarting/i,
  /master\s+shutting\s+down/i,
  /going\s+away/i,
  /statusgoingaway/i,
  /connection\s+reset\s+by\s+peer/i,
  /broken\s+pipe/i,
  /1001\b/,
  /1006\b/,
]

/**
 * 为日志中心常见短暂断开并自动重连的 Agent 记录提供中文友好摘要（原文保留在详情中）。
 * 仅作展示层转换，不改变采集内容。
 */
export function formatIssueDisplay(message: string, detail?: string): IssueDisplay {
  const raw = (message ?? '').trim()
  const hay = `${raw} ${detail ?? ''}`
  const isReconnectMsg =
    /master\s+connection\s+lost/i.test(raw) ||
    /reconnecting/i.test(raw) ||
    /ws\s+ping\s+failed.*reconnecting/i.test(raw)

  if (isReconnectMsg && TRANSIENT_RECONNECT_PATTERNS.some((re) => re.test(hay))) {
    return {
      title: '与主控连接中断，已自动重连',
      rawMessage: raw,
      isFriendly: true,
    }
  }
  return {
    title: raw,
    rawMessage: raw,
    isFriendly: false,
  }
}
