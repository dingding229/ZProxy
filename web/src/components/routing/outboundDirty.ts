export type CreateMode =
  | 'warp_auto'
  | 'warp_import'
  | 'wireguard'
  | 'socks5'
  | 'http'
  | 'node'
  | 'direct'

export const DEFAULT_WG_ENDPOINT = 'engage.cloudflareclient.com:2408'
export const DEFAULT_WG_ADDRESS = '172.16.0.2/32'
export const DEFAULT_WG_MTU = '1280'
export const DEFAULT_SOCKS5_PORT = '1080'
export const DEFAULT_HTTP_PORT = '8080'

export interface OutboundCreateDraft {
  mode: CreateMode
  name: string
  nodeId: string
  server: string
  port: string
  username: string
  password: string
  useTls: boolean
  sendThroughV4: string
  sendThroughV6: string
  domainStrategy: string
  targetInboundId: string
  viaUserId: string
  secretKey: string
  peerPublicKey: string
  preSharedKey: string
  endpoint: string
  address: string
  reserved: string
  mtu: string
}

/**
 * 新建出站弹窗的「是否有未保存修改」判定：
 * - 仅切换出站类型或程序自动填充的默认值（如 HTTP 默认 8080、SOCKS5 默认 1080、WG 默认 endpoint/address/mtu）不算修改；
 * - 只比较当前出站类型实际生效的字段是否偏离初始默认值，避免用户什么都没填就弹出放弃确认。
 */
export function isCreateOutboundDirty(draft: OutboundCreateDraft): boolean {
  if (draft.name !== '') return true

  if (draft.mode !== 'warp_auto' && draft.nodeId !== '') {
    return true
  }

  switch (draft.mode) {
    case 'warp_auto':
      return draft.mtu !== DEFAULT_WG_MTU || draft.domainStrategy !== ''
    case 'warp_import':
    case 'wireguard':
      return (
        draft.secretKey !== '' ||
        draft.peerPublicKey !== '' ||
        draft.preSharedKey !== '' ||
        draft.endpoint !== DEFAULT_WG_ENDPOINT ||
        draft.address !== DEFAULT_WG_ADDRESS ||
        draft.reserved !== '' ||
        draft.mtu !== DEFAULT_WG_MTU ||
        draft.domainStrategy !== ''
      )
    case 'socks5':
      return (
        draft.server !== '' ||
        draft.port !== DEFAULT_SOCKS5_PORT ||
        draft.username !== '' ||
        draft.password !== '' ||
        draft.sendThroughV4 !== '' ||
        draft.sendThroughV6 !== ''
      )
    case 'http':
      return (
        draft.server !== '' ||
        draft.port !== DEFAULT_HTTP_PORT ||
        draft.username !== '' ||
        draft.password !== '' ||
        draft.useTls !== false ||
        draft.sendThroughV4 !== '' ||
        draft.sendThroughV6 !== ''
      )
    case 'node':
      return draft.targetInboundId !== '' || draft.viaUserId !== ''
    case 'direct':
      return draft.sendThroughV4 !== '' || draft.sendThroughV6 !== '' || draft.domainStrategy !== ''
  }
}
